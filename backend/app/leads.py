"""Lead endpoints. Business rules mirror the existing Streamlit app (main.py)."""
from __future__ import annotations

import re
import uuid
from datetime import UTC, date, datetime
from decimal import Decimal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .auth import current_user, require_role
from .db import get_db
from .log import audit_event
from .models import AuditLog, Lead, LeadAllocation, LeadComment, User

router = APIRouter(prefix="/leads", tags=["leads"])

IST = ZoneInfo("Asia/Kolkata")
MONTHS = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"]
LEAD_ID_PREFIX = "SL"
STATUSES = ("fresh", "allocated", "interested", "lost", "closed")
WRITERS = ("admin", "manager")      # create / edit
ADMINS = ("admin",)                 # archive / restore


# ---------------------------------------------------------------- lead IDs
def make_lead_id(serial: int, lead_date: date) -> str:
    return f"{LEAD_ID_PREFIX}{serial:02d}{MONTHS[lead_date.month - 1]}{str(lead_date.year)[-2:]}"


def next_serial(db: Session, lead_date: date) -> int:
    """Highest serial already used for that month, plus one (same logic as the old app)."""
    suffix = f"{MONTHS[lead_date.month - 1]}{str(lead_date.year)[-2:]}"
    pattern = re.compile(rf"^{LEAD_ID_PREFIX}(\d+){suffix}$", re.IGNORECASE)
    best = 0
    rows = db.execute(select(Lead.lead_id, Lead.legacy_number).where(Lead.lead_id.like(f"{LEAD_ID_PREFIX}%{suffix}")))
    for lead_id, legacy in rows:
        m = pattern.fullmatch(lead_id or "")
        if m:
            best = max(best, int(m.group(1)))
        if isinstance(legacy, int) and (lead_id or "").upper().endswith(suffix):
            best = max(best, legacy)
    return best + 1


def ist_midnight_utc(d: date) -> datetime:
    return datetime(d.year, d.month, d.day, tzinfo=IST).astimezone(UTC)


# ---------------------------------------------------------------- schemas
def _blank_to_none(v):
    if isinstance(v, str):
        v = v.strip()
        return v or None
    return v


class LeadIn(BaseModel):
    model_config = ConfigDict(str_max_length=2000)
    lead_date: date
    company_name: str | None = Field(None, max_length=255)
    contact_name: str | None = Field(None, max_length=255)
    contact_email: str | None = Field(None, max_length=254)
    contact_phone: str | None = Field(None, max_length=40)
    product_type: str | None = Field(None, max_length=120)
    status: str = "fresh"
    allocated_to_name: str | None = Field(None, max_length=120)
    brokerage_received: Decimal | None = Field(None, ge=0, max_digits=16, decimal_places=2)
    net_premium: Decimal | None = Field(None, ge=0, max_digits=16, decimal_places=2)
    comment: str | None = None   # optional first comment (create only)

    _clean = field_validator("company_name", "contact_name", "contact_email", "contact_phone",
                             "product_type", "allocated_to_name", "comment", mode="before")(_blank_to_none)

    @field_validator("status", mode="before")
    @classmethod
    def _status(cls, v):
        v = (v or "fresh").strip().lower()
        v = "lost" if v in {"not interested", "not-interested", "not_interested"} else v
        if v not in STATUSES:
            raise ValueError(f"status must be one of {', '.join(STATUSES)}")
        return v


class LeadSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    lead_id: str
    lead_date: date
    company_name: str | None
    contact_name: str | None
    contact_email: str | None
    contact_phone: str | None
    product_type: str | None
    status: str
    allocated_to_name: str | None
    brokerage_received: Decimal | None
    net_premium: Decimal | None
    is_archived: bool
    updated_at: datetime


class CommentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    body: str
    created_by: str | None
    created_at: datetime


class AllocationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    seq: int
    from_name: str | None
    to_name: str | None
    edited_by: str | None
    edited_at: datetime | None


class DocumentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    file_name: str
    mime_type: str
    size_bytes: int


class LeadDetail(LeadSummary):
    comments: list[CommentOut]
    allocations: list[AllocationOut]
    documents: list[DocumentOut]


class LeadPage(BaseModel):
    total: int
    items: list[LeadSummary]


def _detail(lead: Lead) -> LeadDetail:
    out = LeadDetail.model_validate(lead)
    from .comments import visible_newest_first  # local import avoids a circular import
    out.comments = [CommentOut.model_validate(c) for c in visible_newest_first(lead)]   # newest first, as in the old app
    return out


def _audit(db: Session, user: User, request: Request, action: str, lead: Lead, **detail) -> None:
    ip = request.client.host if request.client else None
    db.add(AuditLog(actor_email=user.email, action=action, entity="lead", entity_id=lead.lead_id, ip=ip, detail=detail))
    safe = {k: v for k, v in detail.items() if k not in ("body", "edits", "changes")}
    if "changes" in detail:  # values can hold client details: they stay in the database, only names go to the log
        safe["changed_fields"] = sorted(detail["changes"])
    audit_event(action, user.email, ip, lead=lead.lead_id, **safe)


TRACKED = ("lead_date", "company_name", "contact_name", "contact_email", "contact_phone", "product_type",
           "status", "allocated_to_name", "net_premium", "brokerage_received")


def _plain(v) -> str | None:
    """Comparable, JSON-safe form: dates as YYYY-MM-DD, money as 250000.00, blanks as None."""
    if v is None or v == "":
        return None
    if isinstance(v, Decimal):
        return f"{v.quantize(Decimal('0.01'))}"
    if isinstance(v, (date, datetime)):
        return v.isoformat()[:10]
    return str(v)


def diff_lead(lead: Lead, body: LeadIn) -> dict[str, dict[str, str | None]]:
    """{field: {"from": old, "to": new}} for each tracked field whose value actually changes."""
    out = {}
    for f in TRACKED:
        old, new = _plain(getattr(lead, f)), _plain(getattr(body, f))
        if old != new:
            out[f] = {"from": old, "to": new}
    return out


def _get_lead(db: Session, lead_pk: uuid.UUID) -> Lead:
    lead = db.get(Lead, lead_pk)
    if not lead:
        raise HTTPException(404, "Lead not found.")
    return lead


# ---------------------------------------------------------------- endpoints
@router.get("", response_model=LeadPage)
def list_leads(
    status: str | None = None, allocated_to: str | None = None,
    month: str | None = Query(None, pattern=r"^\d{4}-(0[1-9]|1[0-2])$", description="YYYY-MM"),
    date_from: date | None = None, date_to: date | None = None, search: str | None = Query(None, max_length=100),
    archived: bool = False, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
    db: Session = Depends(get_db), user: User = Depends(current_user),
):
    q = select(Lead).where(Lead.is_archived.is_(archived))
    if status and status != "all":
        q = q.where(Lead.status == ("lost" if status == "not interested" else status))
    if allocated_to and allocated_to != "all":
        q = q.where(Lead.allocated_to_name == allocated_to)
    if month:
        y, m = int(month[:4]), int(month[5:])
        q = q.where(Lead.lead_date >= date(y, m, 1), Lead.lead_date < date(y + (m == 12), m % 12 + 1, 1))
    if date_from:
        q = q.where(Lead.lead_date >= date_from)
    if date_to:
        q = q.where(Lead.lead_date <= date_to)
    if search and search.strip():
        like = f"%{search.strip().lower().replace('%', '').replace('_', '')}%"
        cols = (Lead.lead_id, Lead.contact_name, Lead.company_name, Lead.contact_email, Lead.contact_phone,
                Lead.product_type, Lead.allocated_to_name, Lead.status)
        q = q.where(or_(*[func.lower(c).like(like) for c in cols]))
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    rows = db.scalars(q.order_by(Lead.lead_date.desc(), Lead.lead_id.desc()).limit(limit).offset(offset)).all()
    return LeadPage(total=total, items=[LeadSummary.model_validate(r) for r in rows])


@router.get("/duplicates")
def find_duplicates(phone: str | None = Query(None, max_length=40), email: str | None = Query(None, max_length=254),
                    db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Active leads that share a phone or email (name alone is not a duplicate signal)."""
    clauses = []
    if phone and phone.strip():
        clauses.append(func.lower(Lead.contact_phone) == phone.strip().lower())
    if email and email.strip():
        clauses.append(func.lower(Lead.contact_email) == email.strip().lower())
    if not clauses:
        return []
    rows = db.scalars(select(Lead).where(Lead.is_archived.is_(False), or_(*clauses))).all()
    return [{"id": str(r.id), "lead_id": r.lead_id, "contact_name": r.contact_name,
             "company_name": r.company_name, "status": r.status} for r in rows]


@router.get("/{lead_pk}", response_model=LeadDetail)
def get_lead(lead_pk: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return _detail(_get_lead(db, lead_pk))


class HistoryEntry(BaseModel):
    at: datetime
    action: str
    actor: str | None
    actor_name: str | None
    changes: dict[str, dict[str, str | None]] = {}
    changes_recorded: bool = False   # False for entries written before field-level tracking existed
    note: str | None = None


def _history_note(action: str, d: dict) -> str | None:
    """A short, safe line. Deleted comment text and file checksums are never shown here."""
    if action == "lead_updated":
        bits = []
        if d.get("comment_added"):
            bits.append("added a comment")
        if d.get("policy_files_detached"):
            bits.append("policy copy detached (status left Closed)")
        return "; ".join(bits) or None
    if action in ("policy_uploaded", "policy_downloaded"):
        return d.get("file")
    if action == "policy_deleted":
        return ", ".join(d.get("files") or []) or None
    return None


@router.get("/{lead_pk}/history", response_model=list[HistoryEntry])
def lead_history(lead_pk: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Every recorded action on this lead in the new app, newest first, with who did it."""
    lead = _get_lead(db, lead_pk)
    rows = db.scalars(select(AuditLog).where(AuditLog.entity == "lead", AuditLog.entity_id == lead.lead_id)
                      .order_by(AuditLog.at.desc(), AuditLog.id.desc()).limit(500)).all()
    actors = {r.actor_email for r in rows if r.actor_email}
    names = dict(db.execute(select(User.email, User.full_name).where(User.email.in_(actors))).all()) if actors else {}
    return [HistoryEntry(at=r.at if r.at.tzinfo else r.at.replace(tzinfo=UTC), action=r.action, actor=r.actor_email,
                         actor_name=names.get(r.actor_email), changes=(r.detail or {}).get("changes") or {},
                         changes_recorded="changes" in (r.detail or {}),
                         note=_history_note(r.action, r.detail or {})) for r in rows]


@router.post("", response_model=LeadDetail, status_code=201)
def create_lead(body: LeadIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_role(*WRITERS))):
    now = datetime.now(UTC)
    for _ in range(5):  # unique lead_id is the guard; retry if two people save at once
        serial = next_serial(db, body.lead_date)
        lead = Lead(
            lead_id=make_lead_id(serial, body.lead_date), legacy_number=serial,
            lead_date=body.lead_date, lead_date_utc=ist_midnight_utc(body.lead_date),
            company_name=body.company_name, contact_name=body.contact_name, contact_email=body.contact_email,
            contact_phone=body.contact_phone, product_type=body.product_type, status=body.status,
            allocated_to_name=body.allocated_to_name, brokerage_received=body.brokerage_received,
            net_premium=body.net_premium, schema_version=5, created_by=user.email,
            email_recipients=[], extra={}, created_at=now, updated_at=now,
        )
        if body.comment:
            lead.comments.append(LeadComment(body=body.comment, created_by=user.email, created_at=now))
        if body.allocated_to_name:  # initial allocation record, as in the old app
            lead.allocations.append(LeadAllocation(seq=0, from_name=body.allocated_to_name, to_name=None,
                                                   edited_by=user.email, edited_at=now))
        try:
            with db.begin_nested():
                db.add(lead)
                db.flush()
            break
        except IntegrityError:
            # The failed savepoint already detached the new lead; just try the next serial.
            if lead in db:
                db.expunge(lead)
    else:
        raise HTTPException(409, "Could not generate a unique Lead ID. Please try again.")
    _audit(db, user, request, "lead_created", lead)
    db.commit()
    return _detail(lead)


@router.patch("/{lead_pk}", response_model=LeadDetail)
def update_lead(lead_pk: uuid.UUID, body: LeadIn, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_role(*WRITERS))):
    lead = _get_lead(db, lead_pk)
    if lead.is_archived:
        raise HTTPException(409, "Restore this lead before editing it.")
    apply_update(db, user, request, lead, body)
    db.commit()
    return _detail(lead)


def apply_update(db: Session, user: User, request: Request, lead: Lead, body: LeadIn) -> None:
    """Every lead edit goes through here (the edit form and the pipeline board), so the rules and the audit
    trail are identical whichever screen made the change. The caller commits."""
    now = datetime.now(UTC)
    changes = diff_lead(lead, body)
    prev_alloc, next_alloc = lead.allocated_to_name, body.allocated_to_name
    # Allocation history is written only when an existing assignee changes to a different one (old rule).
    if prev_alloc and next_alloc and prev_alloc.strip().lower() != next_alloc.strip().lower():
        lead.allocations.append(LeadAllocation(seq=len(lead.allocations), from_name=prev_alloc, to_name=next_alloc,
                                               edited_by=user.email, edited_at=now))
    # The Lead ID never changes after creation, even if the lead date moves to another month.
    for f in ("company_name", "contact_name", "contact_email", "contact_phone", "product_type",
              "status", "brokerage_received", "net_premium"):
        setattr(lead, f, getattr(body, f))
    lead.allocated_to_name = next_alloc
    lead.lead_date, lead.lead_date_utc = body.lead_date, ist_midnight_utc(body.lead_date)
    removed = 0
    if body.status != "closed" and lead.documents:  # the old app keeps a policy copy only on closed leads
        removed = len(lead.documents)
        lead.documents.clear()
    if body.comment:
        lead.comments.append(LeadComment(body=body.comment, created_by=user.email, created_at=now))
    lead.updated_at = now
    _audit(db, user, request, "lead_updated", lead, changes=changes, comment_added=bool(body.comment),
           policy_files_detached=removed)


@router.post("/{lead_pk}/archive", response_model=LeadDetail)
def archive_lead(lead_pk: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_role(*ADMINS))):
    lead = _get_lead(db, lead_pk)
    if not lead.is_archived:
        lead.is_archived, lead.archived_at, lead.archived_by = True, datetime.now(UTC), user.email
        _audit(db, user, request, "lead_archived", lead)
        db.commit()
    return _detail(lead)


@router.post("/{lead_pk}/restore", response_model=LeadDetail)
def restore_lead(lead_pk: uuid.UUID, request: Request, db: Session = Depends(get_db), user: User = Depends(require_role(*ADMINS))):
    lead = _get_lead(db, lead_pk)
    if lead.is_archived:
        lead.is_archived, lead.archived_at, lead.archived_by = False, None, None
        lead.updated_at = datetime.now(UTC)
        _audit(db, user, request, "lead_restored", lead)
        db.commit()
    return _detail(lead)
