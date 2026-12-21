"""Pure MongoDB-document -> relational-row transforms. No database or network access here."""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any
from zoneinfo import ZoneInfo

IST = ZoneInfo("Asia/Kolkata")

KNOWN_LEAD_FIELDS = {
    "_id", "leadId", "legacyNumber", "leadDate", "companyName", "contactName", "contactEmail",
    "contactPhone", "productType", "allocatedTo", "leadStatus", "brokerageReceived", "netPremium",
    "policyCopy", "notes", "allocationHistory", "emailRecipients", "messageText", "schemaVersion",
    "createdAt", "updatedAt", "isArchived", "archivedAt", "archivedBy", "originalId", "createdBy",
}


def utc(value: Any) -> datetime | None:
    """pymongo returns naive datetimes in UTC by default; make them explicit."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return None


def money(value: Any) -> Decimal | None:
    if value is None or value == "":
        return None
    try:
        d = Decimal(str(value).replace(",", "").strip())
    except InvalidOperation:
        return None
    return d.quantize(Decimal("0.01"))


def clean(value: Any) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    return s or None


def status(value: Any) -> str:
    s = (clean(value) or "fresh").lower()
    if s in {"not interested", "not-interested", "not_interested", "lost"}:
        return "lost"
    return s if s in {"fresh", "allocated", "interested", "closed"} else "fresh"


def json_safe(value: Any) -> Any:
    """Recursively convert BSON types (ObjectId, datetime, bytes, Decimal128) to JSON-safe values."""
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items() if k != "policyCopy"}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if isinstance(value, datetime):
        return (utc(value)).isoformat()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


@dataclass
class PolicyFile:
    file_name: str
    mime_type: str
    data: bytes
    sha256: str
    uploaded_by: str | None
    uploaded_at: datetime | None

    def storage_key(self, lead_id: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", self.file_name)[:120] or "policy-copy"
        return f"policy/{lead_id}/{self.sha256[:16]}-{safe}"


@dataclass
class LeadBundle:
    lead: dict
    comments: list[dict] = field(default_factory=list)       # each has "edits": [...]
    allocations: list[dict] = field(default_factory=list)
    policy: PolicyFile | None = None
    warnings: list[str] = field(default_factory=list)


def decode_policy(raw: Any, warnings: list[str]) -> PolicyFile | None:
    if not isinstance(raw, dict) or not raw.get("data"):
        return None
    try:
        data = base64.b64decode(raw["data"], validate=False)
    except (binascii.Error, ValueError) as exc:
        # Never import a lead without an attachment that exists in the source: stop and let a human look.
        raise ValueError("policyCopy.data is not valid base64; the policy copy cannot be migrated") from exc
    return PolicyFile(
        file_name=clean(raw.get("name")) or "policy-copy",
        mime_type=clean(raw.get("mimeType")) or "application/octet-stream",
        data=data, sha256=hashlib.sha256(data).hexdigest(),
        uploaded_by=clean(raw.get("uploadedBy")), uploaded_at=utc(raw.get("uploadedAt")),
    )


def _policy_or_fail(doc: dict, warnings: list[str]) -> PolicyFile | None:
    try:
        return decode_policy(doc.get("policyCopy"), warnings)
    except ValueError as exc:
        raise ValueError(f"lead {doc.get('leadId')!r}: {exc}") from exc


def transform_lead(doc: dict) -> LeadBundle:
    warnings: list[str] = []
    lead_date_utc = utc(doc.get("leadDate")) or utc(doc.get("createdAt"))
    if lead_date_utc is None:
        raise ValueError(f"lead {doc.get('leadId')!r} has no leadDate or createdAt")
    if not doc.get("leadDate"):
        warnings.append("leadDate missing; createdAt used")
    lead_date: date = lead_date_utc.astimezone(IST).date()
    alloc = doc.get("allocatedTo") or {}
    legacy_number = doc.get("legacyNumber")

    lead = {
        "legacy_mongo_id": str(doc["_id"]),
        "lead_id": clean(doc.get("leadId")),
        "legacy_number": legacy_number if isinstance(legacy_number, int) else None,
        "lead_date": lead_date,
        "lead_date_utc": lead_date_utc,
        "company_name": clean(doc.get("companyName")),
        "contact_name": clean(doc.get("contactName")),
        "contact_email": clean(doc.get("contactEmail")),
        "contact_phone": clean(doc.get("contactPhone")),
        "product_type": clean(doc.get("productType")),
        "status": status(doc.get("leadStatus")),
        "brokerage_received": money(doc.get("brokerageReceived")),
        "net_premium": money(doc.get("netPremium")),
        "allocated_to_name": clean(alloc.get("displayName")) if isinstance(alloc, dict) else clean(alloc),
        "is_archived": bool(doc.get("isArchived")),
        "archived_at": utc(doc.get("archivedAt")),
        "archived_by": clean(doc.get("archivedBy")),
        "email_recipients": json_safe(doc.get("emailRecipients") or []),
        "message_text": clean(doc.get("messageText")),
        "schema_version": doc.get("schemaVersion") if isinstance(doc.get("schemaVersion"), int) else None,
        "extra": json_safe({k: v for k, v in doc.items() if k not in KNOWN_LEAD_FIELDS}),
        "created_by": clean(doc.get("createdBy")),
        "created_at": utc(doc.get("createdAt")) or lead_date_utc,
        "updated_at": utc(doc.get("updatedAt")) or utc(doc.get("createdAt")) or lead_date_utc,
    }
    if not lead["lead_id"]:
        raise ValueError(f"lead {doc['_id']} has no leadId")
    if status(doc.get("leadStatus")) != (clean(doc.get("leadStatus")) or "fresh").lower():
        warnings.append(f"status {doc.get('leadStatus')!r} normalised to {lead['status']!r}")
    if isinstance(alloc, dict) and (alloc.get("userId") or alloc.get("email")):
        lead["extra"]["allocatedTo_ids"] = json_safe({"userId": alloc.get("userId"), "email": alloc.get("email")})

    comments = []
    for note in doc.get("notes") or []:
        if not isinstance(note, dict):
            warnings.append("non-object note skipped")
            continue
        comments.append({
            "legacy_note_id": clean(note.get("noteId")),
            "body": str(note.get("text") or ""),
            "created_by": clean(note.get("createdBy")),
            "created_at": utc(note.get("createdAt")) or lead["created_at"],
            "edits": [
                {"previous_text": str(e.get("previousText") or ""), "edited_by": clean(e.get("editedBy")),
                 "edited_at": utc(e.get("editedAt"))}
                for e in (note.get("editHistory") or []) if isinstance(e, dict)
            ],
        })

    seen: set[tuple[str, str]] = set()   # same rule as the old app's dedupe_notes()
    for c in comments:
        key = (c["body"].strip(), (c["created_by"] or "").strip().lower())
        c["is_hidden"] = (not key[0]) or key in seen
        seen.add(key)

    allocations = [
        {"seq": i, "from_name": clean(r.get("from")), "to_name": clean(r.get("to")),
         "edited_by": clean(r.get("editedBy")), "edited_at": utc(r.get("editedAt"))}
        for i, r in enumerate(doc.get("allocationHistory") or []) if isinstance(r, dict)
    ]
    return LeadBundle(lead=lead, comments=comments, allocations=allocations,
                      policy=_policy_or_fail(doc, warnings), warnings=warnings)


def transform_archive(doc: dict) -> dict:
    return {
        "legacy_mongo_id": str(doc["_id"]),
        "original_lead_mongo_id": str(doc["originalId"]) if doc.get("originalId") else None,
        "lead_id": clean(doc.get("leadId")),
        "archived_at": utc(doc.get("archivedAt")),
        "archived_by": clean(doc.get("archivedBy")),
        "snapshot": json_safe(doc),  # policy bytes excluded; the live lead holds the file
    }


OFFICIAL_DOMAIN = "salasarservices.com"


def _official(email: str | None) -> str | None:
    """Exact-domain check (no sub-domains or look-alikes), same rule as sign-in."""
    e = (email or "").strip().lower()
    local, at, domain = e.rpartition("@")
    return e if at and local and "@" not in local and domain == OFFICIAL_DOMAIN else None


def transform_user(doc: dict, user_map: dict[str, str | dict]) -> tuple[dict | None, str | None]:
    """Return (user row, problem). Password hashes are NOT migrated; users are re-invited.

    `user_map` is keyed by legacy username (any case). A value is either an email or
    {"email": ..., "full_name": ...}. The file lives outside git: it names real colleagues.
    """
    username = (clean(doc.get("username")) or "").lstrip("@").lower()
    entry = None
    for key, value in user_map.items():
        names = [key, *(value.get("aliases", []) if isinstance(value, dict) else [])]
        if username in {str(n).strip().lstrip("@").lower() for n in names}:
            entry = value
            break
    if isinstance(entry, str):
        entry = {"email": entry}
    email = _official((entry or {}).get("email"))
    if not email:
        return None, f"no @{OFFICIAL_DOMAIN} address mapped for legacy user {username!r}"
    role = doc.get("role") if doc.get("role") in {"admin", "manager", "viewer"} else "viewer"
    full_name = (clean(entry.get("full_name")) or clean(doc.get("fullName")) or clean(doc.get("name")))
    return {
        "email": email, "legacy_username": username, "role": role, "full_name": full_name,
        "is_active": bool(doc.get("isActive", True)), "created_by": clean(doc.get("createdBy")),
        "created_at": utc(doc.get("createdAt")) or datetime.now(UTC),
    }, None
