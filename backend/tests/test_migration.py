"""Migration tests use synthetic documents only (no real client data)."""
import base64
import hashlib
from datetime import UTC, datetime

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.models import Base, Lead, LeadComment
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


def test_user_mapping_carries_a_name_and_matches_any_case():
    row, problem = transform_user({"username": "Asha", "role": "manager"},
                                  {"ASHA": {"email": "team.mailbox@salasarservices.com", "full_name": "Asha Example"}})
    assert problem is None
    assert row["email"] == "team.mailbox@salasarservices.com" and row["full_name"] == "Asha Example"
    assert row["legacy_username"] == "asha" and row["role"] == "manager"


def test_user_mapping_rejects_outside_or_look_alike_domains():
    for bad in ("asha@gmail.com", "asha@salasarservices.com.evil.io", "asha@mail.salasarservices.com", "a@b@salasarservices.com"):
        row, problem = transform_user({"username": "asha"}, {"asha": bad})
        assert row is None and "asha" in problem, bad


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


# ---- every record a legacy user made follows them to their new account -----------------------------
from collections import Counter  # noqa: E402

from migration.authors import AuthorMap, count_by_author  # noqa: E402
from migration.cli import tally_authors  # noqa: E402

ASHA = {"sal.asha": {"email": "team.mailbox@salasarservices.com", "full_name": "Asha Example", "aliases": ["@sal.asha"]}}


def _variant_leads():
    """Same person stamped three ways, as seen in the old data."""
    full, minimal = sample_leads()
    full["notes"][0]["createdBy"] = "sal.asha"
    full["notes"][0]["editHistory"][0]["editedBy"] = "@sal.asha"
    full["allocationHistory"][0]["editedBy"] = "@Sal.Asha"
    full["allocationHistory"][1]["editedBy"] = "sal.asha"
    full["policyCopy"]["uploadedBy"] = "@sal.asha"
    minimal = {**minimal, "isArchived": True, "archivedAt": dt(2025, 11, 9), "archivedBy": "@sal.asha"}
    return [full, minimal]


def test_every_stamp_variant_moves_to_the_new_account():
    m = AuthorMap(ASHA)
    full, minimal = (m.apply(transform_lead(d)) for d in _variant_leads())
    who = "team.mailbox@salasarservices.com"
    assert full.comments[0]["created_by"] == who and full.comments[0]["edits"][0]["edited_by"] == who
    assert [a["edited_by"] for a in full.allocations] == [who, who]
    assert full.policy.uploaded_by == who and minimal.lead["archived_by"] == who
    assert full.comments[1]["created_by"] == "ravi"                      # other people untouched
    assert full.lead["extra"]["legacy_authors"] == {"sal.asha": who, "@sal.asha": who, "@Sal.Asha": who}  # originals kept
    assert any("NOT MAPPED" in line and "ravi" in line for line in m.report())


def test_user_row_matches_alias_with_or_without_at_sign():
    for username in ("sal.asha", "@sal.asha", "SAL.ASHA"):
        row, problem = transform_user({"username": username, "role": "manager"}, ASHA)
        assert problem is None and row["email"] == "team.mailbox@salasarservices.com" and row["full_name"] == "Asha Example"


def test_tally_counts_each_kind_for_one_person():
    full, minimal = _variant_leads()
    kinds, touched = tally_authors([full, minimal], [{"leadId": "SL02NOV25", "archivedBy": "@sal.asha"}],
                                   [{"createdBy": "aritra"}], match=["sal.asha"])
    totals = {k: sum(c.values()) for k, c in kinds.items()}
    assert totals == {"comments written": 1, "comment edits": 1, "allocation changes": 2, "policy copies uploaded": 1,
                      "leads archived": 1, "archive records": 1, "users created": 0}
    assert kinds["allocation changes"] == Counter({"@Sal.Asha": 1, "sal.asha": 1})   # shows the spellings found
    assert touched == {"SL01NOV25", "SL02NOV25"}


def test_reconcile_checks_each_persons_totals(tmp_path):
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    store = LocalBlobStore(tmp_path)
    m = AuthorMap(ASHA)
    bundles = [m.apply(transform_lead(d)) for d in _variant_leads()]
    archive = [m.apply_archive(transform_archive({"_id": "65f0000000000000000000a1", "leadId": "SL02NOV25",
                                                  "archivedAt": dt(2025, 11, 9), "archivedBy": "@sal.asha"}))]
    by_author = {w: dict(k) for w, k in count_by_author((bundles, archive)).items()}
    assert by_author["team.mailbox@salasarservices.com"] == {
        "comments": 1, "comment_edits": 1, "allocation_changes": 2, "policy_uploads": 1, "archived_leads": 1, "archive_snapshots": 1}
    with Session(engine) as db:
        for b in bundles:
            load_lead(db, b, store)
        load_archive(db, archive[0])
        db.commit()
        assert reconcile(db, {"by_author": by_author}) == []
        db.execute(LeadComment.__table__.update().values(created_by="someone.else@salasarservices.com"))  # simulate a slip
        assert any("comments: source=1 target=0" in f for f in reconcile(db, {"by_author": by_author}))
