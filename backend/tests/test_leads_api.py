from datetime import UTC, datetime

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app import security
from app.config import Settings, get_settings
from app.db import get_db, get_engine
from app.main import app
from app.models import Base, Lead, LeadComment, PolicyDocument, User

S = Settings(password_pepper="pepper", jwt_secret="j" * 40,
             totp_encryption_key=Fernet.generate_key().decode(), cookie_secure=False)
PW = "Tr1cky-Horse-Battery!"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("LEADBOX_DATABASE_URL", "sqlite+pysqlite:///:memory:")
    get_engine.cache_clear(); get_settings.cache_clear()
    engine = get_engine()
    Base.metadata.create_all(engine)
    app.dependency_overrides[get_settings] = lambda: S

    def _db():
        with Session(engine, expire_on_commit=False) as s:
            yield s
    app.dependency_overrides[get_db] = _db
    with Session(engine) as db:
        now = datetime.now(UTC)
        for email, role in (("mgr@salasarservices.com", "manager"), ("view@salasarservices.com", "viewer")):
            db.add(User(email=email, role=role, password_hash=security.hash_password(PW, S), email_verified_at=now))
        # admins must have an authenticator app
        secret = security.new_totp_secret()
        db.add(User(email="adm@salasarservices.com", role="admin", password_hash=security.hash_password(PW, S),
                    email_verified_at=now, totp_enabled=True, totp_secret_enc=security.encrypt_secret(secret, S)))
        db.commit()
    env.secret = secret
    yield engine
    app.dependency_overrides.clear()


def login(email: str) -> TestClient:
    c = TestClient(app, base_url="http://testserver")
    body = {"email": email, "password": PW}
    if email.startswith("adm"):
        import pyotp
        body["totp_code"] = pyotp.TOTP(env.secret).now()
    assert c.post("/auth/login", json=body).status_code == 200
    return c


def new_lead(c, **kw):
    payload = {"lead_date": "2026-11-05", "contact_name": "A Person", "contact_phone": "90000 00000", **kw}
    return c.post("/leads", json=payload)


def test_requires_login(env):
    assert TestClient(app).get("/leads").status_code == 401


def test_viewer_can_read_but_not_write(env):
    mgr, view = login("mgr@salasarservices.com"), login("view@salasarservices.com")
    pk = new_lead(mgr).json()["id"]
    assert view.get("/leads").json()["total"] == 1
    assert view.get(f"/leads/{pk}").status_code == 200
    assert new_lead(view).status_code == 403
    assert view.patch(f"/leads/{pk}", json={"lead_date": "2026-11-05"}).status_code == 403


def test_lead_ids_follow_monthly_serial_in_ist(env):
    mgr = login("mgr@salasarservices.com")
    ids = [new_lead(mgr).json()["lead_id"] for _ in range(3)]
    assert ids == ["SL01NOV26", "SL02NOV26", "SL03NOV26"]
    assert new_lead(mgr, lead_date="2026-12-01").json()["lead_id"] == "SL01DEC26"   # counter resets each month
    # continues after migrated data
    with Session(env) as db:
        db.add(Lead(lead_id="SL40JAN26", lead_date=datetime(2026, 1, 5).date(),
                    lead_date_utc=datetime(2026, 1, 4, 18, 30, tzinfo=UTC), status="fresh"))
        db.commit()
    assert new_lead(mgr, lead_date="2026-01-20").json()["lead_id"] == "SL41JAN26"


def test_create_with_comment_and_allocation_records_history(env):
    mgr = login("mgr@salasarservices.com")
    d = new_lead(mgr, comment="  first call  ", allocated_to_name="Ravi", status="Interested").json()
    assert d["status"] == "interested" and d["comments"][0]["body"] == "first call"
    assert [(a["from_name"], a["to_name"]) for a in d["allocations"]] == [("Ravi", None)]


def test_validation(env):
    mgr = login("mgr@salasarservices.com")
    assert new_lead(mgr, status="weird").status_code == 422
    assert new_lead(mgr, brokerage_received="-5").status_code == 422
    assert new_lead(mgr, brokerage_received="abc").status_code == 422
    assert new_lead(mgr, lead_date="not-a-date").status_code == 422
    assert new_lead(mgr, status="not interested").json()["status"] == "lost"


def test_edit_rules_match_old_app(env):
    mgr = login("mgr@salasarservices.com")
    pk = new_lead(mgr, allocated_to_name="Ravi").json()["id"]
    lead_id = mgr.get(f"/leads/{pk}").json()["lead_id"]
    # changing assignee logs history; moving the date to another month keeps the ID
    r = mgr.patch(f"/leads/{pk}", json={"lead_date": "2026-12-03", "allocated_to_name": "Meena",
                                        "status": "allocated", "comment": "handed over"}).json()
    assert r["lead_id"] == lead_id and r["lead_date"] == "2026-12-03"
    assert [(a["from_name"], a["to_name"]) for a in r["allocations"]] == [("Ravi", None), ("Ravi", "Meena")]
    assert [c["body"] for c in r["comments"]] == ["handed over"]
    # same assignee again (different case) logs nothing
    r = mgr.patch(f"/leads/{pk}", json={"lead_date": "2026-12-03", "allocated_to_name": "meena", "status": "allocated"}).json()
    assert len(r["allocations"]) == 2


def test_policy_copy_detached_when_status_leaves_closed(env):
    mgr = login("mgr@salasarservices.com")
    pk = new_lead(mgr, status="closed").json()["id"]
    with Session(env) as db:
        import uuid
        db.add(PolicyDocument(lead_pk=uuid.UUID(pk), file_name="p.pdf", mime_type="application/pdf", size_bytes=3,
                              sha256="0" * 64, storage_key="policy/x"))
        db.commit()
    assert len(mgr.get(f"/leads/{pk}").json()["documents"]) == 1
    r = mgr.patch(f"/leads/{pk}", json={"lead_date": "2026-11-05", "status": "lost"}).json()
    assert r["documents"] == []


def test_filters_search_and_pagination(env):
    mgr = login("mgr@salasarservices.com")
    new_lead(mgr, lead_date="2026-10-02", contact_name="Alpha", status="lost", allocated_to_name="Ravi")
    new_lead(mgr, lead_date="2026-11-10", contact_name="Beta", company_name="Gamma Pvt", status="closed")
    new_lead(mgr, lead_date="2026-11-30", contact_name="Delta", status="closed")
    new_lead(mgr, lead_date="2026-12-01", contact_name="Eps", status="fresh")
    names = lambda r: [i["contact_name"] for i in r.json()["items"]]
    assert names(mgr.get("/leads?month=2026-11")) == ["Delta", "Beta"]                   # newest first, IST month
    assert names(mgr.get("/leads?status=closed&month=2026-11")) == ["Delta", "Beta"]
    assert names(mgr.get("/leads?allocated_to=Ravi")) == ["Alpha"]
    assert names(mgr.get("/leads?search=gamma")) == ["Beta"]
    assert names(mgr.get("/leads?date_from=2026-11-01&date_to=2026-11-10")) == ["Beta"]
    page = mgr.get("/leads?limit=2&offset=2").json()
    assert page["total"] == 4 and len(page["items"]) == 2
    assert mgr.get("/leads?month=2026-13").status_code == 422
    assert mgr.get("/leads?limit=1000").status_code == 422


def test_search_cannot_inject_wildcards(env):
    mgr = login("mgr@salasarservices.com")
    new_lead(mgr, contact_name="Alpha")
    assert mgr.get("/leads?search=%25").json()["total"] == 1    # '%' is stripped, so it is just an empty match-all


def test_duplicates_by_phone_or_email_only(env):
    mgr = login("mgr@salasarservices.com")
    new_lead(mgr, contact_name="Same Name", contact_phone="111", contact_email="Dup@Example.test")
    new_lead(mgr, contact_name="Same Name", contact_phone="222")
    assert len(mgr.get("/leads/duplicates?phone=111").json()) == 1
    assert len(mgr.get("/leads/duplicates?email=dup@example.test").json()) == 1
    assert mgr.get("/leads/duplicates").json() == []


def test_archive_and_restore_are_admin_only(env):
    mgr, adm = login("mgr@salasarservices.com"), login("adm@salasarservices.com")
    pk = new_lead(mgr).json()["id"]
    assert mgr.post(f"/leads/{pk}/archive").status_code == 403
    assert adm.post(f"/leads/{pk}/archive").json()["is_archived"] is True
    assert mgr.get("/leads").json()["total"] == 0
    assert mgr.get("/leads?archived=true").json()["total"] == 1
    assert mgr.patch(f"/leads/{pk}", json={"lead_date": "2026-11-05"}).status_code == 409   # must restore first
    assert mgr.post(f"/leads/{pk}/restore").status_code == 403
    assert adm.post(f"/leads/{pk}/restore").json()["is_archived"] is False
    assert mgr.get("/leads").json()["total"] == 1


def test_hidden_comments_not_returned(env):
    mgr = login("mgr@salasarservices.com")
    pk = new_lead(mgr, comment="visible").json()["id"]
    with Session(env) as db:
        import uuid
        db.add(LeadComment(lead_pk=uuid.UUID(pk), body="visible", created_by="x", created_at=datetime.now(UTC), is_hidden=True))
        db.commit()
    assert [c["body"] for c in mgr.get(f"/leads/{pk}").json()["comments"]] == ["visible"]


def test_unknown_lead_is_404(env):
    mgr = login("mgr@salasarservices.com")
    assert mgr.get("/leads/00000000-0000-0000-0000-000000000000").status_code == 404


def test_lead_id_collision_is_retried_not_a_server_error(env, monkeypatch):
    mgr = login("mgr@salasarservices.com")
    assert new_lead(mgr).json()["lead_id"] == "SL01NOV26"
    from app import leads as leads_module
    real, calls = leads_module.next_serial, []

    def racing(db, d):                       # first attempt sees a stale serial, as if two people saved at once
        calls.append(1)
        return 1 if len(calls) == 1 else real(db, d)
    monkeypatch.setattr(leads_module, "next_serial", racing)
    r = new_lead(mgr)
    assert r.status_code == 201 and r.json()["lead_id"] == "SL02NOV26" and len(calls) == 2


def test_every_edit_records_old_and_new_values(env, capsys):
    c = login("mgr@salasarservices.com")
    lead = new_lead(c, company_name="Sample Co", status="allocated", allocated_to_name="Karan D.", net_premium="250000").json()
    base = {"lead_date": "2026-11-05", "contact_name": "A Person", "contact_phone": "90000 00000",
            "company_name": "Sample Co", "status": "allocated", "allocated_to_name": "Karan D.", "net_premium": "250000.00"}
    capsys.readouterr()
    r = c.patch(f"/leads/{lead['id']}", json={**base, "status": "interested", "allocated_to_name": "Riya M.",
                                              "net_premium": "300000", "contact_phone": "91111 11111", "comment": "Quote sent"})
    assert r.status_code == 200
    log_line = capsys.readouterr().out
    assert "91111" not in log_line and "Riya" not in log_line            # values never reach Cloud Logging
    assert '"changed_fields": ["allocated_to_name", "contact_phone", "net_premium", "status"]' in log_line

    # saving again with nothing changed records an empty change set, not a false one
    assert c.patch(f"/leads/{lead['id']}", json={**base, "status": "interested", "allocated_to_name": "Riya M.",
                                                 "net_premium": "300000", "contact_phone": "91111 11111"}).status_code == 200

    hist = login("view@salasarservices.com").get(f"/leads/{lead['id']}/history").json()   # viewers may read history
    assert [h["action"] for h in hist] == ["lead_updated", "lead_updated", "lead_created"]
    assert hist[0]["changes"] == {} and hist[0]["changes_recorded"] is True
    assert hist[1]["changes"] == {
        "status": {"from": "allocated", "to": "interested"},
        "allocated_to_name": {"from": "Karan D.", "to": "Riya M."},
        "net_premium": {"from": "250000.00", "to": "300000.00"},
        "contact_phone": {"from": "90000 00000", "to": "91111 11111"},
    }
    assert hist[1]["note"] == "added a comment" and hist[1]["actor"] == "mgr@salasarservices.com"


def test_history_shows_names_and_hides_deleted_comment_text(env):
    with Session(env) as db:
        u = db.query(User).filter_by(email="mgr@salasarservices.com").one()
        u.full_name = "Sample Manager"
        db.commit()
    c = login("mgr@salasarservices.com")
    lead = new_lead(c, comment="secret words").json()
    adm = login("adm@salasarservices.com")
    cid = adm.get(f"/leads/{lead['id']}").json()["comments"][0]["id"]
    assert adm.delete(f"/leads/{lead['id']}/comments/{cid}").status_code in (200, 204)
    hist = c.get(f"/leads/{lead['id']}/history").json()
    assert hist[0]["action"] == "comment_deleted" and "secret" not in str(hist)
    assert hist[-1]["actor_name"] == "Sample Manager"
