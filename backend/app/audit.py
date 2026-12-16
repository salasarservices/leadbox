"""Audit log viewer for administrators. Read-only: nothing here changes the log.

Every entry is shown with a short, safe summary. Comment text, tokens, passwords and file checksums are never
returned, even though some of them sit in the stored detail for investigators with database access.
"""
from __future__ import annotations

import csv
import io
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .auth import require_role
from .db import get_db
from .models import AuditLog, User

router = APIRouter(prefix="/audit", tags=["audit"])
IST = ZoneInfo("Asia/Kolkata")
WARNING = {"login_failed", "login_totp_failed", "login_blocked_locked", "refresh_reuse_detected", "password_change_failed"}
FIELD_NAMES = {"lead_date": "Lead date", "company_name": "Company", "contact_name": "Contact", "contact_email": "Email",
               "contact_phone": "Phone", "product_type": "Product", "status": "Status", "allocated_to_name": "Allocated to",
               "net_premium": "Net premium", "brokerage_received": "Brokerage"}


class AuditRow(BaseModel):
    id: int
    at: datetime
    actor: str | None
    actor_name: str | None
    action: str
    entity: str | None
    entity_id: str | None
    ip: str | None
    warning: bool
    summary: str | None
    changes: dict[str, dict[str, str | None]] = {}


class AuditPage(BaseModel):
    total: int
    items: list[AuditRow]


def summary(action: str, d: dict) -> str | None:
    """One plain line per entry. Built from an allow-list, so new detail keys never leak by accident."""
    d = d or {}
    if action == "lead_updated":
        names = [FIELD_NAMES.get(f, f) for f in (d.get("changes") or {})]
        bits = ([f"changed {', '.join(names)}"] if names else
                ["saved with no changes"] if "changes" in d else [])
        bits += ["added a comment"] if d.get("comment_added") else []
        bits += ["policy copy detached"] if d.get("policy_files_detached") else []
        return "; ".join(bits) or None
    if action in ("policy_uploaded", "policy_downloaded"):
        return d.get("file")
    if action == "policy_deleted":
        return ", ".join(d.get("files") or []) or None
    if action == "user_created":
        return f"role {d.get('role')}" if d.get("role") else None
    if action == "user_updated":
        parts = []
        if "role" in d:
            r = d["role"]
            parts.append(f"role {r[0]} → {r[1]}" if isinstance(r, list) and len(r) == 2 else f"role → {r}")
        if "is_active" in d:
            parts.append("reactivated" if d["is_active"] else "deactivated")
        if "full_name" in d:
            parts.append("name changed")
        return ", ".join(parts) or None
    if action == "refresh_reuse_detected":
        return "a used sign-in token was presented again; that session was ended"
    return None


def _filtered(category: str, actor: str | None, q: str | None, date_from: date | None, date_to: date | None):
    stmt = select(AuditLog)
    if category == "sign_in":
        stmt = stmt.where(AuditLog.entity.is_(None))
    elif category == "leads":
        stmt = stmt.where(AuditLog.entity == "lead")
    elif category == "users":
        stmt = stmt.where(AuditLog.entity == "user")
    elif category == "warnings":
        stmt = stmt.where(AuditLog.action.in_(WARNING))
    if actor:
        stmt = stmt.where(AuditLog.actor_email == actor.strip().lower())
    if q and q.strip():
        like = f"%{q.strip().lower().replace('%', '').replace('_', '')}%"
        stmt = stmt.where(or_(func.lower(AuditLog.entity_id).like(like), func.lower(AuditLog.actor_email).like(like),
                              func.lower(AuditLog.action).like(like)))
    if date_from:   # calendar days are Indian days
        stmt = stmt.where(AuditLog.at >= datetime.combine(date_from, time.min, IST).astimezone(UTC))
    if date_to:
        stmt = stmt.where(AuditLog.at < datetime.combine(date_to + timedelta(days=1), time.min, IST).astimezone(UTC))
    return stmt


def _rows(db: Session, entries) -> list[AuditRow]:
    actors = {e.actor_email for e in entries if e.actor_email}
    names = dict(db.execute(select(User.email, User.full_name).where(User.email.in_(actors))).all()) if actors else {}
    return [AuditRow(id=e.id, at=e.at if e.at.tzinfo else e.at.replace(tzinfo=UTC), actor=e.actor_email,
                     actor_name=names.get(e.actor_email), action=e.action, entity=e.entity, entity_id=e.entity_id,
                     ip=e.ip, warning=e.action in WARNING, summary=summary(e.action, e.detail),
                     changes=(e.detail or {}).get("changes") or {} if e.action == "lead_updated" else {})
            for e in entries]


Filters = dict  # the parsed query filters, passed straight to _filtered()


def filters(category: str = Query("all", pattern="^(all|sign_in|leads|users|warnings)$"),
            actor: str | None = Query(None, max_length=254), q: str | None = Query(None, max_length=100),
            date_from: date | None = None, date_to: date | None = None) -> Filters:
    return {"category": category, "actor": actor, "q": q, "date_from": date_from, "date_to": date_to}


@router.get("", response_model=AuditPage)
def list_audit(f: Filters = Depends(filters), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
               db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    stmt = _filtered(**f)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    entries = db.scalars(stmt.order_by(AuditLog.at.desc(), AuditLog.id.desc()).limit(limit).offset(offset)).all()
    return AuditPage(total=total, items=_rows(db, entries))


@router.get("/actors")
def list_actors(db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    """Everyone who appears in the log, for the person filter."""
    emails = sorted(e for e in db.scalars(select(AuditLog.actor_email).distinct()) if e)
    names = dict(db.execute(select(User.email, User.full_name).where(User.email.in_(emails))).all()) if emails else {}
    return [{"email": e, "name": names.get(e)} for e in emails]


def _cell(v) -> str:
    """Stop spreadsheet formula injection: a cell starting with = + - @ is read as text."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@router.get("/export.csv")
def export_csv(f: Filters = Depends(filters), db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    entries = db.scalars(_filtered(**f).order_by(AuditLog.at.desc(), AuditLog.id.desc()).limit(20000)).all()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["When (IST)", "Person", "Email", "Action", "Record", "Details", "IP address"])
    for r in _rows(db, entries):
        changes = "; ".join(f"{FIELD_NAMES.get(k, k)}: {c.get('from') or '—'} → {c.get('to') or '—'}" for k, c in r.changes.items())
        w.writerow([_cell(x) for x in (r.at.astimezone(IST).strftime("%d %b %Y %H:%M:%S"), r.actor_name, r.actor, r.action,
                                       r.entity_id, changes or r.summary, r.ip)])
    stamp = datetime.now(IST).strftime("%Y-%m-%d")
    return StreamingResponse(iter(["﻿" + buf.getvalue()]), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="leadbox-audit-{stamp}.csv"',
                                      "Cache-Control": "no-store"})
