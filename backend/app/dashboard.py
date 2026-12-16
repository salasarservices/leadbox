"""Dashboard figures. Read-only, available to every signed-in user.

Definitions (the old app kept no status history, so figures describe the leads' CURRENT state):
- A lead belongs to a period by its lead date (IST). Archived leads are left out.
- Conversion is by cohort: of the leads created in the period, how many are now allocated or beyond,
  interested or closed, and closed. Lost leads count in "created" only.
- Brokerage is the brokerage recorded on the leads created in the period.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import current_user
from .db import get_db
from .models import AuditLog, Lead, User

router = APIRouter(prefix="/dashboard", tags=["dashboard"])
IST = ZoneInfo("Asia/Kolkata")
MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
OPEN = ("fresh", "allocated", "interested")
STALE_DAYS = 7


class Metric(BaseModel):
    value: Decimal
    previous: Decimal


class Stage(BaseModel):
    stage: str
    count: int


class MonthPoint(BaseModel):
    month: str
    label: str
    count: int


class Slice(BaseModel):
    name: str
    count: int
    percent: float


class Person(BaseModel):
    name: str
    open_leads: int


class StaleLead(BaseModel):
    id: str
    lead_id: str
    company_name: str | None
    status: str
    allocated_to: str | None
    last_update: datetime
    days: int


class Event(BaseModel):
    action: str
    lead_id: str | None
    actor: str | None
    at: datetime


class Period(BaseModel):
    key: str
    label: str
    start: date
    end: date
    previous_label: str


class DashboardOut(BaseModel):
    period: Period
    created: Metric
    reached_interested: Metric
    closed: Metric
    brokerage: Metric
    funnel: list[Stage]
    monthly: list[MonthPoint]
    status_counts: dict[str, int]
    product_mix: list[Slice]
    team: list[Person]
    needs_attention: list[StaleLead]
    recent_activity: list[Event]


def _idx(y: int, m: int) -> int:
    return y * 12 + m - 1


def _ym(i: int) -> tuple[int, int]:
    return i // 12, i % 12 + 1


def _first(i: int) -> date:
    y, m = _ym(i)
    return date(y, m, 1)


def _last(i: int) -> date:
    return _first(i + 1) - timedelta(days=1)


def _fy_start_idx(i: int) -> int:
    y, m = _ym(i)
    return _idx(y if m >= 4 else y - 1, 4)


def _label(i: int) -> str:
    y, m = _ym(i)
    return f"{MON[m - 1]} {y}"


def _aware(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt


def _window(period: str, end_idx: int) -> tuple[int, int, int, int, str, str]:
    """(start, end, previous_start, previous_end, label, previous_label), all as month indexes."""
    if period == "month":
        return end_idx, end_idx, end_idx - 1, end_idx - 1, _label(end_idx), _label(end_idx - 1)
    if period == "quarter":
        s = end_idx - 2
        return s, end_idx, s - 3, s - 1, "Last 3 months", "the 3 months before"
    s = _fy_start_idx(end_idx)
    n = end_idx - s
    y, _ = _ym(s)
    return s, end_idx, s - 12, s - 12 + n, f"FY {y}-{str(y + 1)[2:]} to date", "the same period last year"


def _bucket(rows: list[Lead], s: int, e: int) -> list[Lead]:
    return [r for r in rows if s <= _idx(r.lead_date.year, r.lead_date.month) <= e]


def _sum(rows: list[Lead]) -> Decimal:
    return sum((r.brokerage_received or Decimal(0) for r in rows), Decimal(0))


def _norm(name: str | None) -> str:
    return " ".join((name or "").split()).casefold()


@router.get("", response_model=DashboardOut)
def dashboard(period: Literal["month", "quarter", "fy"] = "month",
              month: str | None = Query(None, pattern=r"^\d{4}-(0[1-9]|1[0-2])$", description="End month, YYYY-MM"),
              db: Session = Depends(get_db), user: User = Depends(current_user)):
    now = datetime.now(UTC)
    if month:
        y, m = int(month[:4]), int(month[5:])
    else:
        t = now.astimezone(IST)
        y, m = t.year, t.month
    end_idx = _idx(y, m)
    if end_idx < _idx(2000, 1) or end_idx > _idx(2100, 12):
        raise HTTPException(422, "Month is out of range.")
    s, e, ps, pe, label, prev_label = _window(period, end_idx)

    # The team is small and the lead count modest, so the figures are computed in one pass over live leads.
    leads = list(db.scalars(select(Lead).where(Lead.is_archived.is_(False))))
    cur, prev = _bucket(leads, s, e), _bucket(leads, ps, pe)

    def reached(rows: list[Lead], *statuses: str) -> int:
        return sum(1 for r in rows if r.status in statuses)

    def allocated(rows: list[Lead]) -> int:
        return sum(1 for r in rows if r.status in ("allocated", "interested", "closed") or r.allocated_to_name)

    def metric(f) -> Metric:
        return Metric(value=Decimal(f(cur)), previous=Decimal(f(prev)))

    counts = Counter(r.status for r in leads)
    series = defaultdict(int)
    for r in leads:
        series[_idx(r.lead_date.year, r.lead_date.month)] += 1
    monthly = [MonthPoint(month=f"{_ym(i)[0]}-{_ym(i)[1]:02d}", label=MON[_ym(i)[1] - 1], count=series[i])
               for i in range(end_idx - 11, end_idx + 1)]

    spellings: dict[str, Counter] = defaultdict(Counter)
    for r in cur:
        spellings[_norm(r.product_type)][" ".join((r.product_type or "Not specified").split())] += 1
    ranked = sorted(((sum(c.values()), c.most_common(1)[0][0]) for c in spellings.values()), reverse=True)
    total = sum(n for n, _ in ranked)
    top, rest = ranked[:4], sum(n for n, _ in ranked[4:])
    mix = [Slice(name=nm, count=n, percent=round(n / total * 100, 1)) for n, nm in top]
    if rest:
        mix.append(Slice(name="Other", count=rest, percent=round(rest / total * 100, 1)))

    open_by = Counter((r.allocated_to_name or "").strip() for r in leads if r.status in ("allocated", "interested"))
    team = [Person(name=n, open_leads=c) for n, c in open_by.most_common(8) if n]

    cutoff = now - timedelta(days=STALE_DAYS)
    stale = sorted((r for r in leads if r.status in OPEN and _aware(r.updated_at) < cutoff), key=lambda r: _aware(r.updated_at))
    needs = [StaleLead(id=str(r.id), lead_id=r.lead_id, company_name=r.company_name, status=r.status,
                       allocated_to=r.allocated_to_name, last_update=_aware(r.updated_at),
                       days=(now - _aware(r.updated_at)).days) for r in stale[:10]]

    events = db.scalars(select(AuditLog).where(AuditLog.entity == "lead").order_by(AuditLog.at.desc()).limit(8))
    activity = [Event(action=a.action, lead_id=a.entity_id, actor=a.actor_email, at=_aware(a.at)) for a in events]

    return DashboardOut(
        period=Period(key=period, label=label, start=_first(s), end=_last(e), previous_label=prev_label),
        created=metric(len),
        reached_interested=metric(lambda rows: reached(rows, "interested", "closed")),
        closed=metric(lambda rows: reached(rows, "closed")),
        brokerage=Metric(value=_sum(cur), previous=_sum(prev)),
        funnel=[Stage(stage="Created", count=len(cur)), Stage(stage="Allocated", count=allocated(cur)),
                Stage(stage="Interested", count=reached(cur, "interested", "closed")),
                Stage(stage="Closed", count=reached(cur, "closed"))],
        monthly=monthly, status_counts={k: counts.get(k, 0) for k in ("fresh", "allocated", "interested", "lost", "closed")},
        product_mix=mix, team=team, needs_attention=needs, recent_activity=activity,
    )
