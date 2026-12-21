"""Pipeline board: leads grouped by status, and moving a lead from one stage to another.

A move is an ordinary lead edit (same rules, same audit entry with old and new values), made through
leads.apply_update. It checks the lead has not been moved by someone else since the board was loaded.
"""
from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .auth import current_user, require_role
from .db import get_db
from .leads import STATUSES, WRITERS, LeadDetail, LeadIn, _blank_to_none, _detail, _get_lead, apply_update
from .models import Lead, PolicyDocument, User

router = APIRouter(prefix="/pipeline", tags=["pipeline"])
ORDER = ("fresh", "allocated", "interested", "closed", "lost")
OPEN = ("fresh", "allocated", "interested")
NEEDS_PERSON = ("allocated", "interested", "closed")
STALE_DAYS = 7
CARDS_PER_COLUMN = 100


class Card(BaseModel):
    id: uuid.UUID
    lead_id: str
    lead_date: date
    company_name: str | None
    contact_name: str | None
    product_type: str | None
    allocated_to_name: str | None
    net_premium: Decimal | None
    updated_at: datetime
    has_policy: bool
    idle_days: int
    stale: bool


class Column(BaseModel):
    status: str
    count: int
    premium_total: Decimal
    items: list[Card]


class Board(BaseModel):
    columns: list[Column]
    products: list[str]
    people: list[str]
    stale_days: int = STALE_DAYS


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


@router.get("", response_model=Board)
def board(month: str | None = Query(None, pattern=r"^\d{4}-(0[1-9]|1[0-2])$"), product: str | None = Query(None, max_length=120),
          allocated_to: str | None = Query(None, max_length=120), stale_only: bool = False,
          db: Session = Depends(get_db), user: User = Depends(current_user)):
    now = datetime.now(UTC)
    cutoff = now - timedelta(days=STALE_DAYS)
    base = select(Lead).where(Lead.is_archived.is_(False))
    if month:
        y, m = int(month[:4]), int(month[5:])
        base = base.where(Lead.lead_date >= date(y, m, 1), Lead.lead_date < date(y + (m == 12), m % 12 + 1, 1))
    if product:
        base = base.where(Lead.product_type == product)
    if allocated_to == "__none__":
        base = base.where(Lead.allocated_to_name.is_(None))
    elif allocated_to:
        base = base.where(Lead.allocated_to_name == allocated_to)
    if stale_only:   # only open leads can be stale; closed and lost are finished
        base = base.where(Lead.status.in_(OPEN), Lead.updated_at < cutoff)

    columns = []
    for st in ORDER:
        q = base.where(Lead.status == st)
        sub = q.subquery()
        count, total = db.execute(select(func.count(), func.coalesce(func.sum(sub.c.net_premium), 0)).select_from(sub)).one()
        rows = db.scalars(q.order_by(Lead.updated_at.desc(), Lead.lead_id.desc()).limit(CARDS_PER_COLUMN)).all()
        with_policy = set(db.scalars(select(PolicyDocument.lead_pk).where(PolicyDocument.lead_pk.in_([r.id for r in rows])))) if rows else set()
        cards = []
        for r in rows:
            idle = (now - _aware(r.updated_at)).days
            cards.append(Card(id=r.id, lead_id=r.lead_id, lead_date=r.lead_date, company_name=r.company_name,
                              contact_name=r.contact_name, product_type=r.product_type, allocated_to_name=r.allocated_to_name,
                              net_premium=r.net_premium, updated_at=_aware(r.updated_at), has_policy=r.id in with_policy,
                              idle_days=idle, stale=st in OPEN and idle >= STALE_DAYS))
        columns.append(Column(status=st, count=count, premium_total=Decimal(total).quantize(Decimal("0.01")), items=cards))

    active = select(Lead).where(Lead.is_archived.is_(False))
    products = sorted(p for p in db.scalars(active.with_only_columns(Lead.product_type).distinct()) if p)
    people = sorted(p for p in db.scalars(active.with_only_columns(Lead.allocated_to_name).distinct()) if p)
    return Board(columns=columns, products=products, people=people)


class Move(BaseModel):
    from_status: str = Field(..., description="The stage the card was in on the user's screen")
    to_status: str
    allocated_to_name: str | None = Field(None, max_length=120)
    comment: str | None = Field(None, max_length=2000)
    confirm_policy_detach: bool = False

    _clean = field_validator("allocated_to_name", "comment", mode="before")(_blank_to_none)

    @field_validator("from_status", "to_status")
    @classmethod
    def _known(cls, v: str) -> str:
        if v not in STATUSES:
            raise ValueError(f"must be one of {', '.join(STATUSES)}")
        return v


@router.post("/{lead_pk}/move", response_model=LeadDetail)
def move(lead_pk: uuid.UUID, body: Move, request: Request, db: Session = Depends(get_db),
         user: User = Depends(require_role(*WRITERS))):
    lead = _get_lead(db, lead_pk)
    if lead.is_archived:
        raise HTTPException(409, "This lead has been archived. Refresh the board.")
    if lead.status != body.from_status:
        raise HTTPException(409, "Someone else has just moved this lead. The board has been refreshed; please try again.")
    person = body.allocated_to_name or lead.allocated_to_name
    if body.to_status in NEEDS_PERSON and not person:
        raise HTTPException(422, "Name the person this lead is allocated to before moving it here.")
    if body.to_status != "closed" and lead.documents and not body.confirm_policy_detach:
        raise HTTPException(409, "policy_detach_needs_confirmation")
    if body.to_status == lead.status and not body.allocated_to_name and not body.comment:
        return _detail(lead)
    update = LeadIn(lead_date=lead.lead_date, company_name=lead.company_name, contact_name=lead.contact_name,
                    contact_email=lead.contact_email, contact_phone=lead.contact_phone, product_type=lead.product_type,
                    status=body.to_status, allocated_to_name=person, brokerage_received=lead.brokerage_received,
                    net_premium=lead.net_premium, comment=body.comment)
    apply_update(db, user, request, lead, update)
    db.commit()
    return _detail(lead)
