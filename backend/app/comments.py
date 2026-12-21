"""Comment endpoints. Rules mirror the Streamlit app:
viewers read only; managers add comments and may edit only the newest visible one; admins edit/delete any.
Edits keep the previous text. Repeated/blank legacy comments (is_hidden) are never shown or editable.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import current_user, require_role
from .db import get_db
from .log import audit_event
from .models import AuditLog, Lead, LeadComment, LeadCommentEdit, User

router = APIRouter(prefix="/leads/{lead_pk}/comments", tags=["comments"])
MAX_LEN = 5000


class CommentIn(BaseModel):
    model_config = ConfigDict(str_max_length=MAX_LEN)
    body: str

    @field_validator("body")
    @classmethod
    def _clean(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Comment cannot be empty.")
        return v


class EditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    previous_text: str
    edited_by: str | None
    edited_at: datetime | None


class CommentFull(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    body: str
    created_by: str | None
    created_at: datetime
    edits: list[EditOut]
    editable: bool = False
    deletable: bool = False


def _lead(db: Session, lead_pk: uuid.UUID, *, writable: bool = False) -> Lead:
    lead = db.get(Lead, lead_pk)
    if not lead:
        raise HTTPException(404, "Lead not found.")
    if writable and lead.is_archived:
        raise HTTPException(409, "Restore this lead before changing its comments.")
    return lead


def _ts(c: LeadComment) -> datetime:
    t = c.created_at
    return t.replace(tzinfo=UTC) if t.tzinfo is None else t


def visible_newest_first(lead: Lead) -> list[LeadComment]:
    return sorted((c for c in lead.comments if not c.is_hidden), key=_ts, reverse=True)


def _present(c: LeadComment, user: User, newest: LeadComment | None) -> CommentFull:
    out = CommentFull.model_validate(c)
    out.editable = user.role == "admin" or (user.role == "manager" and newest is not None and c.id == newest.id)
    out.deletable = user.role == "admin"
    return out


def _audit(db: Session, user: User, request: Request, action: str, lead: Lead, **detail) -> None:
    ip = request.client.host if request.client else None
    db.add(AuditLog(actor_email=user.email, action=action, entity="lead", entity_id=lead.lead_id, ip=ip, detail=detail))
    audit_event(action, user.email, ip, lead=lead.lead_id, **{k: v for k, v in detail.items() if k not in ("body", "edits")})


@router.get("", response_model=list[CommentFull])
def list_comments(lead_pk: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(current_user)):
    lead = _lead(db, lead_pk)
    comments = visible_newest_first(lead)
    newest = comments[0] if comments else None
    return [_present(c, user, newest) for c in comments]


@router.post("", response_model=CommentFull, status_code=201)
def add_comment(lead_pk: uuid.UUID, body: CommentIn, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_role("admin", "manager"))):
    lead = _lead(db, lead_pk, writable=True)
    now = datetime.now(UTC)
    comment = LeadComment(body=body.body, created_by=user.email, created_at=now)
    lead.comments.append(comment)
    lead.updated_at = now
    _audit(db, user, request, "comment_added", lead)
    db.commit()
    return _present(comment, user, comment)   # it is now the newest


@router.patch("/{comment_id}", response_model=CommentFull)
def edit_comment(lead_pk: uuid.UUID, comment_id: uuid.UUID, body: CommentIn, request: Request,
                 db: Session = Depends(get_db), user: User = Depends(require_role("admin", "manager"))):
    lead = _lead(db, lead_pk, writable=True)
    visible = visible_newest_first(lead)
    comment = next((c for c in visible if c.id == comment_id), None)
    if not comment:
        raise HTTPException(404, "Comment not found.")
    newest = visible[0]
    if user.role == "manager" and comment.id != newest.id:
        raise HTTPException(403, "Managers can edit only the most recent comment.")
    if body.body != comment.body.strip():      # unchanged text is a no-op, as in the old app
        now = datetime.now(UTC)
        comment.edits.append(LeadCommentEdit(previous_text=comment.body, edited_by=user.email, edited_at=now))
        comment.body = body.body
        lead.updated_at = now
        _audit(db, user, request, "comment_edited", lead, comment_id=str(comment.id))
        db.commit()
    return _present(comment, user, newest)


@router.delete("/{comment_id}", status_code=204)
def delete_comment(lead_pk: uuid.UUID, comment_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_role("admin"))):
    lead = _lead(db, lead_pk, writable=True)
    comment = db.scalar(select(LeadComment).where(LeadComment.id == comment_id, LeadComment.lead_pk == lead.id,
                                                  LeadComment.is_hidden.is_(False)))
    if not comment:
        raise HTTPException(404, "Comment not found.")
    # Deletion is permanent (as in the old app), so the text goes into the audit log first.
    _audit(db, user, request, "comment_deleted", lead, comment_id=str(comment.id), body=comment.body,
           written_by=comment.created_by, edits=[e.previous_text for e in comment.edits])
    lead.comments.remove(comment)
    lead.updated_at = datetime.now(UTC)
    db.commit()
