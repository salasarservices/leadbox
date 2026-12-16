"""Auth endpoints: login (+TOTP), refresh rotation with reuse detection, logout, accept-invite."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from . import security
from .config import Settings, get_settings
from .db import get_db
from .log import audit_event
from .models import AuditLog, AuthToken, User

router = APIRouter(prefix="/auth", tags=["auth"])
GENERIC_FAIL = "Incorrect email or password."
ACCESS_COOKIE, REFRESH_COOKIE = "lb_access", "lb_refresh"


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(dt: datetime | None) -> datetime | None:
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=UTC)


def _audit(db: Session, action: str, email: str | None, request: Request, **detail) -> None:
    ip = request.client.host if request.client else None
    db.add(AuditLog(actor_email=email, action=action, ip=ip, detail=detail))
    audit_event(action, email, ip, **detail)


def _issue_access(user: User, s: Settings) -> str:
    now = _now()
    payload = {"sub": str(user.id), "role": user.role, "iat": now, "exp": now + timedelta(minutes=s.access_token_minutes)}
    return jwt.encode(payload, s.jwt_secret.get_secret_value(), algorithm="HS256")


def _issue_refresh(db: Session, user: User, s: Settings, request: Request, family: uuid.UUID | None = None) -> str:
    token, digest = security.new_token()
    db.add(AuthToken(user_id=user.id, kind="refresh", token_hash=digest, family_id=family or uuid.uuid4(),
                     expires_at=_now() + timedelta(days=s.refresh_token_days),
                     ip=request.client.host if request.client else None))
    return token


def _set_cookies(resp: Response, access: str, refresh: str, s: Settings) -> None:
    common = dict(httponly=True, secure=s.cookie_secure, samesite="strict")
    resp.set_cookie(ACCESS_COOKIE, access, max_age=s.access_token_minutes * 60, path="/", **common)
    resp.set_cookie(REFRESH_COOKIE, refresh, max_age=s.refresh_token_days * 86400, path=f"{s.api_prefix}/auth", **common)


def current_user(request: Request, db: Session = Depends(get_db), s: Settings = Depends(get_settings)) -> User:
    token = request.cookies.get(ACCESS_COOKIE)
    if not token:
        raise HTTPException(401, "Not signed in.")
    try:
        data = jwt.decode(token, s.jwt_secret.get_secret_value(), algorithms=["HS256"], options={"require": ["exp", "sub"]})
    except jwt.PyJWTError:
        raise HTTPException(401, "Session expired.") from None
    user = db.get(User, uuid.UUID(data["sub"]))
    if not user or not user.is_active:
        raise HTTPException(401, "Not signed in.")
    return user


def _register_failure(user: User, s: Settings) -> None:
    """Count a failed password or authenticator code; lock the account after too many."""
    user.failed_attempts += 1
    if user.failed_attempts >= s.max_failed_attempts:
        user.locked_until = _now() + timedelta(minutes=s.lockout_minutes)
        user.failed_attempts = 0


def revoke_sessions(db: Session, user_id: uuid.UUID) -> None:
    db.execute(update(AuthToken).where(AuthToken.user_id == user_id, AuthToken.kind == "refresh",
                                       AuthToken.revoked_at.is_(None)).values(revoked_at=_now()))


def require_role(*roles: str):
    def dep(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(403, "You do not have permission to do that.")
        return user
    return dep


class LoginIn(BaseModel):
    email: str
    password: str
    totp_code: str | None = None


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response,
          db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    try:
        email = security.normalise_email(body.email, s)
    except security.EmailRejected:
        security.verify_password(body.password, None, s)  # keep timing uniform
        raise HTTPException(401, GENERIC_FAIL) from None

    user = db.scalar(select(User).where(User.email == email))
    locked = bool(user and user.locked_until and _aware(user.locked_until) > _now())
    ok = security.verify_password(body.password, user.password_hash if user else None, s)

    if locked:
        _audit(db, "login_blocked_locked", email, request)
        db.commit()
        raise HTTPException(429, "Too many attempts. Try again later.")
    if not (user and ok and user.is_active and user.email_verified_at):
        if user:
            _register_failure(user, s)
        _audit(db, "login_failed", email, request)
        db.commit()
        raise HTTPException(401, GENERIC_FAIL)

    if user.totp_enabled:
        secret = security.decrypt_secret(user.totp_secret_enc, s)
        if not body.totp_code:
            raise HTTPException(401, "Authenticator code required.")
        if not security.verify_totp(secret, body.totp_code):
            _register_failure(user, s)   # guessing the 6-digit code counts toward the lockout
            _audit(db, "login_totp_failed", email, request)
            db.commit()
            raise HTTPException(401, GENERIC_FAIL)
    elif user.role == "admin":
        raise HTTPException(403, "Admins must enrol an authenticator app before signing in.")

    user.failed_attempts, user.locked_until = 0, None
    if security.needs_rehash(user.password_hash):
        user.password_hash = security.hash_password(body.password, s)
    refresh = _issue_refresh(db, user, s, request)
    _audit(db, "login_ok", email, request)
    db.commit()
    _set_cookies(response, _issue_access(user, s), refresh, s)
    return {"email": user.email, "role": user.role, "full_name": user.full_name}


@router.post("/refresh")
def refresh(request: Request, response: Response, db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    raw = request.cookies.get(REFRESH_COOKIE)
    row = db.scalar(select(AuthToken).where(AuthToken.token_hash == security.hash_token(raw or ""), AuthToken.kind == "refresh"))
    if not row:
        raise HTTPException(401, "Session expired.")
    if row.used_at or row.revoked_at:
        # A rotated token was replayed: revoke the whole family.
        db.execute(update(AuthToken).where(AuthToken.family_id == row.family_id, AuthToken.revoked_at.is_(None))
                   .values(revoked_at=_now()))
        _audit(db, "refresh_reuse_detected", None, request, family=str(row.family_id))
        db.commit()
        raise HTTPException(401, "Session expired.")
    user = db.get(User, row.user_id)
    if _aware(row.expires_at) < _now() or not user or not user.is_active:
        raise HTTPException(401, "Session expired.")
    # Claim the token atomically: only one of several concurrent requests can flip used_at from NULL.
    claimed = db.execute(update(AuthToken).where(AuthToken.id == row.id, AuthToken.used_at.is_(None),
                                                 AuthToken.revoked_at.is_(None)).values(used_at=_now()))
    if claimed.rowcount != 1:
        db.execute(update(AuthToken).where(AuthToken.family_id == row.family_id, AuthToken.revoked_at.is_(None))
                   .values(revoked_at=_now()))
        _audit(db, "refresh_reuse_detected", None, request, family=str(row.family_id))
        db.commit()
        raise HTTPException(401, "Session expired.")
    new_refresh = _issue_refresh(db, user, s, request, family=row.family_id)
    db.commit()
    _set_cookies(response, _issue_access(user, s), new_refresh, s)
    return {"ok": True}


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    raw = request.cookies.get(REFRESH_COOKIE)
    row = db.scalar(select(AuthToken).where(AuthToken.token_hash == security.hash_token(raw or "")))
    if row:
        db.execute(update(AuthToken).where(AuthToken.family_id == row.family_id, AuthToken.revoked_at.is_(None))
                   .values(revoked_at=_now()))
        db.commit()
    response.delete_cookie(ACCESS_COOKIE, path="/")
    response.delete_cookie(REFRESH_COOKIE, path=f"{s.api_prefix}/auth")
    return {"ok": True}


class AcceptInviteIn(BaseModel):
    token: str
    password: str


@router.post("/accept-invite")
def accept_invite(body: AcceptInviteIn, request: Request, db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    """Invited user proves mailbox ownership (token sent by email) and sets a password."""
    row = db.scalar(select(AuthToken).where(AuthToken.token_hash == security.hash_token(body.token), AuthToken.kind == "invite"))
    if not row or row.used_at or row.revoked_at or _aware(row.expires_at) < _now():
        raise HTTPException(400, "This invitation link is invalid or has expired.")
    user = db.get(User, row.user_id)
    problems = security.password_problems(body.password, user.email, s)
    if problems:
        raise HTTPException(422, {"password": problems})
    user.password_hash = security.hash_password(body.password, s)
    user.password_changed_at = user.email_verified_at = _now()
    row.used_at = _now()
    user.failed_attempts, user.locked_until = 0, None
    revoke_sessions(db, user.id)          # a new password ends every older session
    _audit(db, "invite_accepted", user.email, request)
    db.commit()
    return {"ok": True}


@router.get("/me")
def me(user: User = Depends(current_user)):
    changed = _aware(user.password_changed_at)
    return {"email": user.email, "role": user.role, "full_name": user.full_name, "totp_enabled": bool(user.totp_enabled),
            "password_changed_at": changed.isoformat() if changed else None}


def _verified_user(db: Session, email_raw: str, password: str, request: Request, s: Settings) -> User:
    """Password check for the pre-sign-in authenticator steps. Same lockout and error text as login."""
    try:
        email = security.normalise_email(email_raw, s)
    except security.EmailRejected:
        security.verify_password(password, None, s)
        raise HTTPException(401, GENERIC_FAIL) from None
    user = db.scalar(select(User).where(User.email == email))
    if user and user.locked_until and _aware(user.locked_until) > _now():
        raise HTTPException(429, "Too many attempts. Try again later.")
    ok = security.verify_password(password, user.password_hash if user else None, s)
    if not (user and ok and user.is_active and user.email_verified_at):
        if user:
            _register_failure(user, s)
        _audit(db, "login_failed", email, request)
        db.commit()
        raise HTTPException(401, GENERIC_FAIL)
    return user


class TotpEnrolIn(BaseModel):
    email: str
    password: str


class TotpConfirmIn(TotpEnrolIn):
    totp_code: str


@router.post("/totp/enrol")
def totp_enrol(body: TotpEnrolIn, request: Request, db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    """Start authenticator-app set-up. Shows the secret (as an otpauth link for a QR code) until it is confirmed."""
    user = _verified_user(db, body.email, body.password, request, s)
    if user.totp_enabled:
        raise HTTPException(409, "An authenticator app is already set up. Ask an administrator to reset it.")
    if user.totp_secret_enc:
        secret = security.decrypt_secret(user.totp_secret_enc, s)
    else:
        secret = security.new_totp_secret()
        user.totp_secret_enc = security.encrypt_secret(secret, s)
    _audit(db, "totp_enrol_started", user.email, request)
    db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="LeadBox")
    return {"secret": secret, "otpauth_uri": uri}


@router.post("/totp/confirm")
def totp_confirm(body: TotpConfirmIn, request: Request, db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    user = _verified_user(db, body.email, body.password, request, s)
    if user.totp_enabled:
        raise HTTPException(409, "An authenticator app is already set up. Ask an administrator to reset it.")
    if not user.totp_secret_enc:
        raise HTTPException(409, "Start the authenticator set-up first.")
    if not security.verify_totp(security.decrypt_secret(user.totp_secret_enc, s), body.totp_code):
        _register_failure(user, s)
        _audit(db, "login_totp_failed", user.email, request)
        db.commit()
        raise HTTPException(401, "That code was not correct. Check the time on your phone and try again.")
    user.totp_enabled = True
    user.failed_attempts = 0
    _audit(db, "totp_enrolled", user.email, request)
    db.commit()
    return {"ok": True}


class ChangePasswordIn(BaseModel):
    current_password: str
    new_password: str


@router.post("/change-password")
def change_password(body: ChangePasswordIn, request: Request, response: Response, db: Session = Depends(get_db),
                    s: Settings = Depends(get_settings), user: User = Depends(current_user)):
    if not security.verify_password(body.current_password, user.password_hash, s):
        _register_failure(user, s)
        _audit(db, "password_change_failed", user.email, request)
        db.commit()
        raise HTTPException(401, "Your current password is not correct.")
    problems = security.password_problems(body.new_password, user.email, s)
    if body.new_password == body.current_password:
        problems.append("Choose a password you have not used just now.")
    if problems:
        raise HTTPException(422, {"password": problems})
    user.password_hash = security.hash_password(body.new_password, s)
    user.password_changed_at = _now()
    revoke_sessions(db, user.id)
    _audit(db, "password_changed", user.email, request)
    db.commit()
    response.delete_cookie(ACCESS_COOKIE, path="/")
    response.delete_cookie(REFRESH_COOKIE, path=f"{s.api_prefix}/auth")
    return {"ok": True, "signed_out": True}
