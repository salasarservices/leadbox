"""Idempotent loader into PostgreSQL + reconciliation. Writes only to the NEW target."""
from __future__ import annotations

import hashlib

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import ArchiveSnapshot, Lead, LeadAllocation, LeadComment, LeadCommentEdit, PolicyDocument, User
from app.storage import BlobStore, LocalBlobStore  # noqa: F401  (LocalBlobStore re-exported for the CLI)

from .transform import LeadBundle


def load_lead(db: Session, b: LeadBundle, store: BlobStore) -> str:
    """Insert one lead with children. Returns 'inserted' or 'skipped' (already present)."""
    if db.scalar(select(Lead.id).where(Lead.legacy_mongo_id == b.lead["legacy_mongo_id"])):
        return "skipped"
    lead = Lead(**b.lead)
    for c in b.comments:
        edits = [LeadCommentEdit(**e) for e in c["edits"]]
        lead.comments.append(LeadComment(**{k: v for k, v in c.items() if k != "edits"}, edits=edits))
    for a in b.allocations:
        lead.allocations.append(LeadAllocation(**a))
    if b.policy:
        key = b.policy.storage_key(b.lead["lead_id"])
        store.put(key, b.policy.data, b.policy.mime_type)
        if hashlib.sha256(store.get(key)).hexdigest() != b.policy.sha256:  # verify what was written
            raise RuntimeError(f"checksum mismatch after upload for {b.lead['lead_id']}")
        lead.documents.append(PolicyDocument(
            file_name=b.policy.file_name, mime_type=b.policy.mime_type, size_bytes=len(b.policy.data),
            sha256=b.policy.sha256, storage_key=key, uploaded_by=b.policy.uploaded_by,
            uploaded_at=b.policy.uploaded_at))
    db.add(lead)
    return "inserted"


def load_archive(db: Session, row: dict) -> str:
    if db.scalar(select(ArchiveSnapshot.id).where(ArchiveSnapshot.legacy_mongo_id == row["legacy_mongo_id"])):
        return "skipped"
    db.add(ArchiveSnapshot(**row))
    return "inserted"


def load_user(db: Session, row: dict) -> str:
    if db.scalar(select(User.id).where(User.email == row["email"])):
        return "skipped"
    db.add(User(**row))
    return "inserted"


def reconcile(db: Session, expected: dict, store: BlobStore | None = None) -> list[str]:
    """Compare target against source-derived expectations. Returns a list of failures (empty = pass).

    `expected` keys: leads, comments, comment_edits, allocations, policy_files, archive_snapshots,
    and `lead_ids` (set of source leadIds).
    """
    fails: list[str] = []
    actual = {
        "leads": db.scalar(select(func.count()).select_from(Lead)),
        "comments": db.scalar(select(func.count()).select_from(LeadComment)),
        "comment_edits": db.scalar(select(func.count()).select_from(LeadCommentEdit)),
        "allocations": db.scalar(select(func.count()).select_from(LeadAllocation)),
        "policy_files": db.scalar(select(func.count()).select_from(PolicyDocument)),
        "archive_snapshots": db.scalar(select(func.count()).select_from(ArchiveSnapshot)),
    }
    if "visible_comments" in expected:
        actual["visible_comments"] = db.scalar(
            select(func.count()).select_from(LeadComment).where(LeadComment.is_hidden.is_(False)))
    for k, v in actual.items():
        if k in expected and expected[k] != v:
            fails.append(f"{k}: source={expected[k]} target={v}")
    if "lead_ids" in expected:
        target_ids = set(db.scalars(select(Lead.lead_id)))
        if missing := expected["lead_ids"] - target_ids:
            fails.append(f"missing lead IDs: {sorted(missing)[:10]}")
    for who, kinds in (expected.get("by_author") or {}).items():
        got = {
            "comments": db.scalar(select(func.count()).select_from(LeadComment).where(LeadComment.created_by == who)),
            "comment_edits": db.scalar(select(func.count()).select_from(LeadCommentEdit).where(LeadCommentEdit.edited_by == who)),
            "allocation_changes": db.scalar(select(func.count()).select_from(LeadAllocation).where(LeadAllocation.edited_by == who)),
            "policy_uploads": db.scalar(select(func.count()).select_from(PolicyDocument).where(PolicyDocument.uploaded_by == who)),
            "archived_leads": db.scalar(select(func.count()).select_from(Lead).where(Lead.archived_by == who)),
            "archive_snapshots": db.scalar(select(func.count()).select_from(ArchiveSnapshot).where(ArchiveSnapshot.archived_by == who)),
        }
        for kind, n in kinds.items():
            if got[kind] != n:
                fails.append(f"{who} {kind}: source={n} target={got[kind]}")
    if store:
        for doc in db.scalars(select(PolicyDocument)):
            if hashlib.sha256(store.get(doc.storage_key)).hexdigest() != doc.sha256:
                fails.append(f"policy checksum mismatch: {doc.storage_key}")
    return fails
