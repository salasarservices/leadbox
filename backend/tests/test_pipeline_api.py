"""Pipeline board: grouping, totals, filters, stale flags, and moving cards safely."""
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.models import AuditLog, Lead, PolicyDocument
from tests.test_leads_api import env, login, new_lead  # noqa: F401


def _col(board, status):
    return next(c for c in board["columns"] if c["status"] == status)


def test_board_groups_totals_and_filters(env):
    mgr = login("mgr@salasarservices.com")
    new_lead(mgr, status="fresh", product_type="Fire", net_premium="100000")
    new_lead(mgr, status="allocated", allocated_to_name="Ravi", product_type="Marine", net_premium="250000.50")
    new_lead(mgr, status="allocated", allocated_to_name="Neha", product_type="Fire", net_premium="50000")
    new_lead(mgr, status="lost", lead_date="2026-10-02")
    b = login("view@salasarservices.com").get("/pipeline").json()      # viewers can look
    assert [c["status"] for c in b["columns"]] == ["fresh", "allocated", "interested", "closed", "lost"]
    alloc = _col(b, "allocated")
    assert alloc["count"] == 2 and alloc["premium_total"] == "300000.50"
    assert b["products"] == ["Fire", "Marine"] and b["people"] == ["Neha", "Ravi"]
    assert _col(mgr.get("/pipeline", params={"product": "Fire"}).json(), "allocated")["count"] == 1
    assert _col(mgr.get("/pipeline", params={"allocated_to": "__none__"}).json(), "allocated")["count"] == 0
    assert _col(mgr.get("/pipeline", params={"month": "2026-10"}).json(), "lost")["count"] == 1
    assert _col(mgr.get("/pipeline", params={"month": "2026-10"}).json(), "fresh")["count"] == 0


def test_stale_flags_only_open_leads(env):
    mgr = login("mgr@salasarservices.com")
    old = new_lead(mgr, status="interested", allocated_to_name="Ravi").json()["id"]
    done = new_lead(mgr, status="lost").json()["id"]
    new_lead(mgr, status="fresh")
    with Session(env) as db:
        for pk in (old, done):
            db.get(Lead, uuid.UUID(pk)).updated_at = datetime.now(UTC) - timedelta(days=9)
        db.commit()
    b = mgr.get("/pipeline").json()
    card = _col(b, "interested")["items"][0]
    assert card["stale"] is True and card["idle_days"] == 9
    assert _col(b, "lost")["items"][0]["stale"] is False
    only = mgr.get("/pipeline", params={"stale_only": True}).json()
    assert [c["count"] for c in only["columns"]] == [0, 0, 1, 0, 0]


def test_move_is_an_audited_edit_with_rules(env):
    mgr = login("mgr@salasarservices.com")
    pk = new_lead(mgr, status="fresh").json()["id"]
    url = f"/pipeline/{pk}/move"
    assert login("view@salasarservices.com").post(url, json={"from_status": "fresh", "to_status": "lost"}).status_code == 403
    r = mgr.post(url, json={"from_status": "fresh", "to_status": "allocated"})
    assert r.status_code == 422 and "Name the person" in r.json()["detail"]
    r = mgr.post(url, json={"from_status": "fresh", "to_status": "allocated", "allocated_to_name": " Ravi ", "comment": "Called today"})
    assert r.status_code == 200 and r.json()["status"] == "allocated" and r.json()["allocated_to_name"] == "Ravi"
    assert r.json()["comments"][0]["body"] == "Called today"
    stale = mgr.post(url, json={"from_status": "fresh", "to_status": "lost"})   # someone else already moved it
    assert stale.status_code == 409 and "Someone else" in stale.json()["detail"]
    with Session(env) as db:
        entry = db.query(AuditLog).filter_by(action="lead_updated").one()
        assert entry.detail["changes"] == {"status": {"from": "fresh", "to": "allocated"},
                                           "allocated_to_name": {"from": None, "to": "Ravi"}}
        assert entry.detail["comment_added"] is True


def test_leaving_closed_asks_before_detaching_the_policy_copy(env):
    mgr = login("mgr@salasarservices.com")
    pk = new_lead(mgr, status="closed", allocated_to_name="Ravi").json()["id"]
    with Session(env) as db:
        db.add(PolicyDocument(lead_pk=uuid.UUID(pk), file_name="p.pdf", mime_type="application/pdf", size_bytes=3,
                              sha256="0" * 64, storage_key="policy/y"))
        db.commit()
    assert _col(mgr.get("/pipeline").json(), "closed")["items"][0]["has_policy"] is True
    url = f"/pipeline/{pk}/move"
    r = mgr.post(url, json={"from_status": "closed", "to_status": "interested"})
    assert r.status_code == 409 and r.json()["detail"] == "policy_detach_needs_confirmation"
    assert mgr.get(f"/leads/{pk}").json()["status"] == "closed"
    r = mgr.post(url, json={"from_status": "closed", "to_status": "interested", "confirm_policy_detach": True})
    assert r.status_code == 200 and r.json()["documents"] == [] and r.json()["status"] == "interested"


def test_archived_leads_stay_off_the_board(env):
    mgr = login("mgr@salasarservices.com")
    pk = new_lead(mgr, status="fresh").json()["id"]
    login("adm@salasarservices.com").post(f"/leads/{pk}/archive")
    assert _col(mgr.get("/pipeline").json(), "fresh")["count"] == 0
    assert mgr.post(f"/pipeline/{pk}/move", json={"from_status": "fresh", "to_status": "lost"}).status_code == 409
