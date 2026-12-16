"""User management (administrators only). Users are never deleted, only deactivated, so the audit trail stays intact.
Invitations are returned to the administrator to share (the invite e-mail sender is not set up yet)."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from . import security
from .auth import require_role, revoke_sessions
from .config import Settings, get_settings
from .db import get_db
from .log import audit_event
from .models import AuditLog, AuthToken, User

router = APIRouter(prefix="/users", tags=["users"])
Role = Literal["admin", "manager", "viewer"]


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    full_name: str | None
    role: str
    is_active: bool
    totp_enabled: bool
    has_password: bool = False
    locked: bool = False
    created_at: datetime
    created_by: str | None


class InviteOut(BaseModel):
    invite_token: str
    invite_url: str | None
    invite_expires_at: datetime


class CreatedOut(InviteOut):
    user: UserOut


class UserCreate(BaseModel):
    email: str
    full_name: str | None = Field(None, max_length=120)
    role: Role = "viewer"


class UserUpdate(BaseModel):
    full_name: str | None = Field(None, max_length=120)
    role: Role | None = None
    is_active: bool | None = None


def _aware(dt: datetime | None) -> datetime | None:
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=UTC)


def _present(u: User) -> UserOut:
    out = UserOut.model_validate(u)
    out.has_password = u.password_hash is not None
    out.locked = bool(u.locked_until and _aware(u.locked_until) > datetime.now(UTC))
    return out


def _audit(db: Session, actor: User, request: Request, action: str, target: User, **detail) -> None:
    ip = request.client.host if request.client else None
    db.add(AuditLog(actor_email=actor.email, action=action, entity="user", entity_id=target.email, ip=ip, detail=detail))
    audit_event(action, actor.email, ip, user=target.email, **detail)


def _get(db: Session, user_id: uuid.UUID) -> User:
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found.")
    return u


def issue_invite(db: Session, user: User, s: Settings, hours: int | None = None) -> InviteOut:
    """Replace any unused invitation with a fresh one. The token is shown once; only its hash is stored."""
    db.execute(update(AuthToken).where(AuthToken.user_id == user.id, AuthToken.kind == "invite",
                                       AuthToken.used_at.is_(None), AuthToken.revoked_at.is_(None))
               .values(revoked_at=datetime.now(UTC)))
    token, digest = security.new_token()
    expires = datetime.now(UTC) + timedelta(hours=hours or s.invite_hours)
    db.add(AuthToken(user_id=user.id, kind="invite", token_hash=digest, expires_at=expires))
    url = f"{s.app_url.rstrip('/')}/accept-invite?token={token}" if s.app_url else None
    return InviteOut(invite_token=token, invite_url=url, invite_expires_at=expires)


def _other_active_admins(db: Session, user: User) -> int:
    return db.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True),
                                                                  User.id != user.id)) or 0


@router.get("", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    return [_present(u) for u in db.scalars(select(User).order_by(User.email))]


@router.post("", response_model=CreatedOut, status_code=201)
def create_user(body: UserCreate, request: Request, db: Session = Depends(get_db), s: Settings = Depends(get_settings),
                admin: User = Depends(require_role("admin"))):
    try:
        email = security.normalise_email(body.email, s)
    except security.EmailRejected as exc:
        raise HTTPException(422, str(exc)) from None
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "A user with this email already exists.")
    user = User(email=email, full_name=(body.full_name or "").strip() or None, role=body.role, created_by=admin.email)
    db.add(user)
    db.flush()
    invite = issue_invite(db, user, s)
    _audit(db, admin, request, "user_created", user, role=body.role)
    db.commit()
    return CreatedOut(user=_present(user), **invite.model_dump())


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, body: UserUpdate, request: Request, db: Session = Depends(get_db),
                admin: User = Depends(require_role("admin"))):
    user = _get(db, user_id)
    losing_admin = user.role == "admin" and user.is_active and (
        (body.role and body.role != "admin") or body.is_active is False)
    if losing_admin:
        if user.id == admin.id:
            raise HTTPException(409, "You cannot remove your own administrator access or deactivate yourself.")
        if _other_active_admins(db, user) == 0:
            raise HTTPException(409, "There must always be at least one active administrator.")
    if user.id == admin.id and body.is_active is False:
        raise HTTPException(409, "You cannot deactivate yourself.")
    changes: dict = {}
    if body.full_name is not None and (body.full_name.strip() or None) != user.full_name:
        user.full_name = body.full_name.strip() or None
        changes["full_name"] = True
    if body.role and body.role != user.role:
        changes["role"] = [user.role, body.role]
        user.role = body.role
    if body.is_active is not None and body.is_active != user.is_active:
        changes["is_active"] = body.is_active
        user.is_active = body.is_active
    if changes:
        if "role" in changes or changes.get("is_active") is False:
            revoke_sessions(db, user.id)
        _audit(db, admin, request, "user_updated", user, **changes)
        db.commit()
    return _present(user)


@router.post("/{user_id}/invite", response_model=InviteOut)
def reissue_invite(user_id: uuid.UUID, request: Request, db: Session = Depends(get_db), s: Settings = Depends(get_settings),
                   admin: User = Depends(require_role("admin"))):
    """New set-up link. Also the way to reset a forgotten password."""
    user = _get(db, user_id)
    if not user.is_active:
        raise HTTPException(409, "Reactivate this user first.")
    invite = issue_invite(db, user, s)
    _audit(db, admin, request, "invite_issued", user)
    db.commit()
    return invite


@router.post("/{user_id}/unlock", response_model=UserOut)
def unlock(user_id: uuid.UUID, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    user = _get(db, user_id)
    user.failed_attempts, user.locked_until = 0, None
    _audit(db, admin, request, "user_unlocked", user)
    db.commit()
    return _present(user)


@router.post("/{user_id}/reset-authenticator", response_model=UserOut)
def reset_authenticator(user_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                        admin: User = Depends(require_role("admin"))):
    """For a lost phone. The person signs in with their password and sets the authenticator up again."""
    user = _get(db, user_id)
    if user.id == admin.id:
        raise HTTPException(409, "Ask another administrator to reset your authenticator.")
    user.totp_enabled, user.totp_secret_enc = False, None
    revoke_sessions(db, user.id)
    _audit(db, admin, request, "authenticator_reset", user)
    db.commit()
    return _present(user)
