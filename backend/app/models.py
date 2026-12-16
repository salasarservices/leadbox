"""PostgreSQL schema for LeadBox.

Designed so every MongoDB field (leads, comments, edit history, allocation
history, policy copy, archive) maps losslessly. Source identifiers are kept
(`legacy_mongo_id`, `lead_id`, `legacy_note_id`) so migration can be reconciled.
"""
from __future__ import annotations

import uuid
from datetime import UTC, date, datetime
from decimal import Decimal

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

JsonType = JSON().with_variant(JSONB(), "postgresql")


def _now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


ROLES = ("admin", "manager", "viewer")
LEAD_STATUSES = ("fresh", "allocated", "interested", "lost", "closed")


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('admin','manager','viewer')", name="ck_users_role"),
        CheckConstraint("email = lower(email)", name="ck_users_email_lower"),
        CheckConstraint("email LIKE '%@salasarservices.com'", name="ck_users_email_domain"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    full_name: Mapped[str | None] = mapped_column(String(120))
    legacy_username: Mapped[str | None] = mapped_column(String(60), unique=True)
    role: Mapped[str] = mapped_column(String(10), default="viewer")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Argon2id hash (peppered). NULL until the invited user sets a password.
    password_hash: Mapped[str | None] = mapped_column(Text)
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    totp_secret_enc: Mapped[str | None] = mapped_column(Text)  # encrypted at rest
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)
    created_by: Mapped[str | None] = mapped_column(String(254))


class AuthToken(Base):
    """Hashed one-time tokens (invite, email verify, password reset) and refresh tokens."""
    __tablename__ = "auth_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(20))  # invite | verify | reset | refresh
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)  # SHA-256 of the token
    family_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)  # refresh rotation family
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    ip: Mapped[str | None] = mapped_column(String(45))


class Lead(Base):
    __tablename__ = "leads"
    __table_args__ = (
        CheckConstraint("status IN ('fresh','allocated','interested','lost','closed')", name="ck_leads_status"),
        Index("ix_leads_status_date", "status", "lead_date"),
        Index("ix_leads_alloc_date", "allocated_to_name", "lead_date"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    legacy_mongo_id: Mapped[str | None] = mapped_column(String(24), unique=True)
    lead_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)  # e.g. SL05NOV25
    legacy_number: Mapped[int | None] = mapped_column(Integer)
    lead_date: Mapped[date] = mapped_column(Date, index=True)  # IST calendar date
    lead_date_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))  # exact source instant
    company_name: Mapped[str | None] = mapped_column(String(255))
    contact_name: Mapped[str | None] = mapped_column(String(255))
    contact_email: Mapped[str | None] = mapped_column(String(254), index=True)
    contact_phone: Mapped[str | None] = mapped_column(String(40), index=True)
    product_type: Mapped[str | None] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(12), default="fresh")
    brokerage_received: Mapped[Decimal | None] = mapped_column(Numeric(16, 2))
    net_premium: Mapped[Decimal | None] = mapped_column(Numeric(16, 2))
    # Source stores a display name only (userId/email are null), so keep the name
    # verbatim and link to a user only when it resolves unambiguously.
    allocated_to_name: Mapped[str | None] = mapped_column(String(120))
    allocated_to_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    archived_by: Mapped[str | None] = mapped_column(String(120))
    email_recipients: Mapped[list] = mapped_column(JsonType, default=list)
    message_text: Mapped[str | None] = mapped_column(Text)
    schema_version: Mapped[int | None] = mapped_column(Integer)
    extra: Mapped[dict] = mapped_column(JsonType, default=dict)  # any unmapped source fields
    created_by: Mapped[str | None] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    comments: Mapped[list[LeadComment]] = relationship(
        back_populates="lead", cascade="all, delete-orphan", order_by="LeadComment.created_at")
    allocations: Mapped[list[LeadAllocation]] = relationship(
        back_populates="lead", cascade="all, delete-orphan", order_by="LeadAllocation.seq")
    documents: Mapped[list[PolicyDocument]] = relationship(
        back_populates="lead", cascade="all, delete-orphan")


class LeadComment(Base):
    __tablename__ = "lead_comments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    lead_pk: Mapped[uuid.UUID] = mapped_column(ForeignKey("leads.id", ondelete="CASCADE"), index=True)
    legacy_note_id: Mapped[str | None] = mapped_column(String(40), unique=True)
    body: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str | None] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # Set for comments the old app never displayed (blank, or a repeat of the same text by the
    # same author on the same lead). Kept so the migration is lossless; hidden in the new UI.
    is_hidden: Mapped[bool] = mapped_column(Boolean, default=False)
    lead: Mapped[Lead] = relationship(back_populates="comments")
    edits: Mapped[list[LeadCommentEdit]] = relationship(
        back_populates="comment", cascade="all, delete-orphan", order_by="LeadCommentEdit.edited_at")


class LeadCommentEdit(Base):
    __tablename__ = "lead_comment_edits"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    comment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("lead_comments.id", ondelete="CASCADE"), index=True)
    previous_text: Mapped[str] = mapped_column(Text)
    edited_by: Mapped[str | None] = mapped_column(String(120))
    edited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    comment: Mapped[LeadComment] = relationship(back_populates="edits")


class LeadAllocation(Base):
    __tablename__ = "lead_allocations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    lead_pk: Mapped[uuid.UUID] = mapped_column(ForeignKey("leads.id", ondelete="CASCADE"), index=True)
    seq: Mapped[int] = mapped_column(Integer)  # preserves source array order
    from_name: Mapped[str | None] = mapped_column(String(120))
    to_name: Mapped[str | None] = mapped_column(String(120))
    edited_by: Mapped[str | None] = mapped_column(String(120))
    edited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lead: Mapped[Lead] = relationship(back_populates="allocations")


class PolicyDocument(Base):
    """Policy-copy metadata. Bytes live in a private GCS bucket at `storage_key`."""
    __tablename__ = "policy_documents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    lead_pk: Mapped[uuid.UUID] = mapped_column(ForeignKey("leads.id", ondelete="CASCADE"), index=True)
    file_name: Mapped[str] = mapped_column(String(255))
    mime_type: Mapped[str] = mapped_column(String(120))
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    storage_key: Mapped[str] = mapped_column(String(512), unique=True)
    uploaded_by: Mapped[str | None] = mapped_column(String(120))
    uploaded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lead: Mapped[Lead] = relationship(back_populates="documents")


class ArchiveSnapshot(Base):
    """Verbatim copy of each `lead-archive` document (lossless; policy bytes excluded)."""
    __tablename__ = "archive_snapshots"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    legacy_mongo_id: Mapped[str] = mapped_column(String(24), unique=True)
    original_lead_mongo_id: Mapped[str | None] = mapped_column(String(24), index=True)
    lead_id: Mapped[str | None] = mapped_column(String(32), index=True)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    archived_by: Mapped[str | None] = mapped_column(String(120))
    snapshot: Mapped[dict] = mapped_column(JsonType)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    actor_email: Mapped[str | None] = mapped_column(String(254), index=True)
    action: Mapped[str] = mapped_column(String(60), index=True)
    entity: Mapped[str | None] = mapped_column(String(60))
    entity_id: Mapped[str | None] = mapped_column(String(64))
    ip: Mapped[str | None] = mapped_column(String(45))
    detail: Mapped[dict] = mapped_column(JsonType, default=dict)
