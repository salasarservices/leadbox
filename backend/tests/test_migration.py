"""Migration tests use synthetic documents only (no real client data)."""
import base64
import hashlib
from datetime import UTC, datetime

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.models import Base, Lead
from migration.load import LocalBlobStore, load_archive, load_lead, load_user, reconcile
from migration.transform import transform_archive, transform_lead, transform_user

PDF = b"%PDF-1.4 synthetic test bytes \x00\xff"


def dt(*a):
    return datetime(*a, tzinfo=UTC)


def sample_leads():
    full = {
        "_id": "65f000000000000000000001", "leadId": "SL01NOV25", "legacyNumber": 1,
        "leadDate": dt(2025, 10, 31, 18, 30),  # = 01 Nov 2025 00:00 IST
        "companyName": " Test Co ", "contactName": "A Person", "contactEmail": "a@example.test",
        "contactPhone": "+91 90000 00000", "productType": "Marine",
        "allocatedTo": {"displayName": "Ravi", "userId": None, "email": None},
        "leadStatus": "closed", "brokerageReceived": "12,50,000", "netPremium": 2500000.5,
        "policyCopy": {"name": "policy 1.pdf", "mimeType": "application/pdf",
                       "data": base64.b64encode(PDF).decode(), "uploadedAt": dt(2025, 11, 2), "uploadedBy": "asha"},
        "notes": [
            {"noteId": "n1", "text": "first", "createdAt": dt(2025, 11, 1), "createdBy": "asha",
             "editHistory": [{"previousText": "frist", "editedBy": "asha", "editedAt": dt(2025, 11, 1, 5)}]},
            {"text": "legacy note without id", "createdAt": dt(2025, 11, 2), "createdBy": "ravi"},
        ],
        "allocationHistory": [{"from": "Ravi", "to": None, "editedAt": dt(2025, 11, 1), "editedBy": "asha"},
                              {"from": "Ravi", "to": "Meena", "editedAt": dt(2025, 11, 3), "editedBy": "asha"}],
        "emailRecipients": ["x@example.test"], "messageText": "hello", "schemaVersion": 4,
        "createdAt": dt(2025, 11, 1), "updatedAt": dt(2025, 11, 4), "weirdNewField": {"k": 1},
    }
    minimal = {"_id": "65f000000000000000000002", "leadId": "SL02NOV25", "leadDate": dt(2025, 11, 5),
               "leadStatus": "not interested", "createdAt": dt(2025, 11, 5)}
    return [full, minimal]


def test_transform_full_lead():
    b = transform_lead(sample_leads()[0])
    assert b.lead["lead_date"].isoformat() == "2025-11-01"            # IST date, not UTC date
    assert b.lead["lead_date_utc"] == dt(2025, 10, 31, 18, 30)         # exact instant kept
    assert str(b.lead["brokerage_received"]) == "1250000.00" and str(b.lead["net_premium"]) == "2500000.50"
    assert b.lead["status"] == "closed" and b.lead["company_name"] == "Test Co"
    assert b.lead["extra"] == {"weirdNewField": {"k": 1}}              # unmapped fields preserved
    assert [c["body"] for c in b.comments] == ["first", "legacy note without id"]
    assert b.comments[0]["edits"][0]["previous_text"] == "frist"
    assert [a["seq"] for a in b.allocations] == [0, 1]
    assert b.policy.sha256 == hashlib.sha256(PDF).hexdigest() and b.policy.data == PDF


def test_repeated_and_blank_comments_are_kept_but_hidden():
    doc = {**sample_leads()[1], "notes": [
        {"noteId": "a", "text": "call back", "createdBy": "Asha", "createdAt": dt(2025, 11, 5)},
        {"noteId": "b", "text": " call back ", "createdBy": "asha", "createdAt": dt(2025, 11, 6)},   # repeat
        {"noteId": "c", "text": "call back", "createdBy": "ravi", "createdAt": dt(2025, 11, 7)},       # other author
        {"noteId": "d", "text": "   ", "createdBy": "asha", "createdAt": dt(2025, 11, 8)},             # blank
    ]}
    b = transform_lead(doc)
    assert len(b.comments) == 4                                   # nothing is dropped
    assert [c["is_hidden"] for c in b.comments] == [False, True, False, True]


def test_transform_minimal_and_status_normalisation():
    b = transform_lead(sample_leads()[1])
    assert b.lead["status"] == "lost" and b.comments == [] and b.policy is None
    assert any("normalised" in w for w in b.warnings)


def test_user_mapping_requires_official_email():
    row, problem = transform_user({"username": "ravi", "role": "manager", "passwordHash": "x"}, {})
    assert row is None and "ravi" in problem
    row, _ = transform_user({"username": "ravi", "role": "manager", "passwordHash": "x"},
                            {"ravi": "Ravi@salasarservices.com"})
    assert row["email"] == "ravi@salasarservices.com" and "password_hash" not in row


def test_full_load_is_idempotent_and_reconciles(tmp_path):
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    store = LocalBlobStore(tmp_path)
    bundles = [transform_lead(d) for d in sample_leads()]
    archive_doc = {"_id": "65f0000000000000000000a1", "originalId": "65f000000000000000000002",
                   "leadId": "SL02NOV25", "archivedAt": dt(2025, 11, 9), "archivedBy": "asha"}
    expected = {"leads": 2, "comments": 2, "comment_edits": 1, "allocations": 2, "policy_files": 1,
                "archive_snapshots": 1, "lead_ids": {"SL01NOV25", "SL02NOV25"}}

    for _ in range(2):  # run twice: second pass must change nothing
        with Session(engine) as db:
            results = [load_lead(db, b, store) for b in bundles]
            load_archive(db, transform_archive(archive_doc))
            load_user(db, transform_user({"username": "r", "role": "viewer"}, {"r": "r@salasarservices.com"})[0])
            db.commit()
        assert results in (["inserted", "inserted"], ["skipped", "skipped"])

    with Session(engine) as db:
        assert reconcile(db, expected, store) == []
        lead = db.scalar(select(Lead).where(Lead.lead_id == "SL01NOV25"))
        assert lead.documents[0].sha256 == hashlib.sha256(PDF).hexdigest()
        # tamper with a stored file: reconciliation must catch it
        (tmp_path / lead.documents[0].storage_key).write_bytes(b"corrupted")
        assert any("checksum mismatch" in f for f in reconcile(db, expected, store))
        assert any("leads: source=3" in f for f in reconcile(db, {**expected, "leads": 3}, store))


def test_undecodable_policy_stops_the_migration():
    import pytest
    doc = {**sample_leads()[0], "policyCopy": {"name": "p.pdf", "mimeType": "application/pdf", "data": "abc"}}
    with pytest.raises(ValueError, match="SL01NOV25.*not valid base64"):
        transform_lead(doc)
