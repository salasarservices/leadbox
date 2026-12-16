"""Policy-copy endpoints. Rules mirror the old app: one policy copy per lead, only while the lead is closed,
PDF or image only. File type is judged from the file's own bytes, never from the name or the browser's claim."""
from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from .auth import current_user, require_role
from .config import Settings, get_settings
from .db import get_db
from .log import audit_event
from .models import AuditLog, Lead, PolicyDocument, User
from .storage import BlobStore, get_store, policy_key

router = APIRouter(prefix="/leads/{lead_pk}/policy", tags=["policy"])

SIGNATURES = (
    (b"%PDF-", "application/pdf", ".pdf"),
    (b"\xff\xd8\xff", "image/jpeg", ".jpg"),
    (b"\x89PNG\r\n\x1a\n", "image/png", ".png"),
)


class PolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    file_name: str
    mime_type: str
    size_bytes: int
    sha256: str
    uploaded_by: str | None
    uploaded_at: datetime | None


def detect_type(data: bytes) -> tuple[str, str] | None:
    for magic, mime, ext in SIGNATURES:
        if data.startswith(magic):
            return mime, ext
    return None


def _lead(db: Session, lead_pk: uuid.UUID) -> Lead:
    lead = db.get(Lead, lead_pk)
    if not lead:
        raise HTTPException(404, "Lead not found.")
    return lead


def _audit(db: Session, user: User, request: Request, action: str, lead: Lead, **detail) -> None:
    ip = request.client.host if request.client else None
    db.add(AuditLog(actor_email=user.email, action=action, entity="lead", entity_id=lead.lead_id, ip=ip, detail=detail))
    audit_event(action, user.email, ip, lead=lead.lead_id, **detail)


def _current(lead: Lead) -> PolicyDocument | None:
    return max(lead.documents, key=lambda d: d.uploaded_at or datetime.min.replace(tzinfo=UTC), default=None)


@router.get("", response_model=PolicyOut)
def policy_info(lead_pk: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(current_user)):
    doc = _current(_lead(db, lead_pk))
    if not doc:
        raise HTTPException(404, "This lead has no policy copy.")
    return doc


@router.put("", response_model=PolicyOut)
async def upload_policy(lead_pk: uuid.UUID, request: Request, file: UploadFile = File(...),
                        db: Session = Depends(get_db), store: BlobStore = Depends(get_store),
                        s: Settings = Depends(get_settings), user: User = Depends(require_role("admin", "manager"))):
    lead = _lead(db, lead_pk)
    if lead.is_archived:
        raise HTTPException(409, "Restore this lead before changing its policy copy.")
    if lead.status != "closed":
        raise HTTPException(409, "A policy copy can be attached only while the lead is closed.")
    limit = s.policy_max_mb * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"The file is larger than {s.policy_max_mb} MB.")
    kind = detect_type(data)
    if not kind:
        raise HTTPException(415, "Only PDF, JPEG or PNG files are accepted.")
    mime, ext = kind

    name = (file.filename or "policy-copy").replace("\\", "/").rsplit("/", 1)[-1].strip() or "policy-copy"
    if not name.lower().endswith(ext) and not (ext == ".jpg" and name.lower().endswith(".jpeg")):
        name = f"{name}{ext}"
    name = name[:200]
    digest = hashlib.sha256(data).hexdigest()
    key = policy_key(lead.lead_id, digest, name)

    old = list(lead.documents)
    store.put(key, data, mime)
    if hashlib.sha256(store.get(key)).hexdigest() != digest:        # confirm what was written
        raise HTTPException(500, "The file could not be stored safely. Please try again.")
    doc = PolicyDocument(file_name=name, mime_type=mime, size_bytes=len(data), sha256=digest, storage_key=key,
                         uploaded_by=user.email, uploaded_at=datetime.now(UTC))
    stale_keys = [d.storage_key for d in old if d.storage_key != key]
    for d in old:
        lead.documents.remove(d)
    db.flush()
    lead.documents.append(doc)
    lead.updated_at = doc.uploaded_at
    _audit(db, user, request, "policy_uploaded", lead, file=name, size=len(data), sha256=digest, replaced=len(old))
    db.commit()
    for k in stale_keys:      # after the commit, so a failure here can never lose the new file
        try:
            store.delete(k)
        except Exception:     # noqa: BLE001 - a leftover file is harmless; the bucket is versioned
            audit_event("policy_cleanup_failed", user.email, None, key=k)
    return doc


@router.get("/download")
def download_policy(lead_pk: uuid.UUID, request: Request, db: Session = Depends(get_db),
                    store: BlobStore = Depends(get_store), user: User = Depends(current_user)):
    lead = _lead(db, lead_pk)
    doc = _current(lead)
    if not doc:
        raise HTTPException(404, "This lead has no policy copy.")
    try:
        data = store.get(doc.storage_key)
    except Exception:  # noqa: BLE001
        raise HTTPException(404, "The stored file could not be found. Please contact the administrator.") from None
    if hashlib.sha256(data).hexdigest() != doc.sha256:
        audit_event("policy_integrity_failed", user.email, None, lead=lead.lead_id)
        raise HTTPException(500, "The stored file failed its integrity check. Please contact the administrator.")
    _audit(db, user, request, "policy_downloaded", lead, file=doc.file_name)
    db.commit()
    return Response(content=data, media_type=doc.mime_type, headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(doc.file_name)}",
        "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
    })


@router.delete("", status_code=204)
def delete_policy(lead_pk: uuid.UUID, request: Request, db: Session = Depends(get_db),
                  store: BlobStore = Depends(get_store), user: User = Depends(require_role("admin", "manager"))):
    lead = _lead(db, lead_pk)
    if lead.is_archived:
        raise HTTPException(409, "Restore this lead before changing its policy copy.")
    docs = list(lead.documents)
    if not docs:
        raise HTTPException(404, "This lead has no policy copy.")
    keys = [d.storage_key for d in docs]
    for d in docs:
        lead.documents.remove(d)
    lead.updated_at = datetime.now(UTC)
    _audit(db, user, request, "policy_deleted", lead, files=[d.file_name for d in docs])
    db.commit()
    for k in keys:
        try:
            store.delete(k)
        except Exception:  # noqa: BLE001
            audit_event("policy_cleanup_failed", user.email, None, key=k)
    return Response(status_code=204)
