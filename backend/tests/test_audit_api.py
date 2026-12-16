"""Admin audit log viewer: access, filters, safe summaries and the CSV export."""
from fastapi.testclient import TestClient

from app.audit import _cell
from app.main import app
from tests.test_leads_api import PW, env, login, new_lead  # noqa: F401


def _activity():
    mgr = login("mgr@salasarservices.com")
    lead = new_lead(mgr, company_name="=Sample Co", comment="private comment words").json()
    mgr.patch(f"/leads/{lead['id']}", json={"lead_date": "2026-11-05", "contact_name": "A Person",
                                            "contact_phone": "91111 11111", "company_name": "=Sample Co", "status": "lost"})
    bad = TestClient(app, base_url="http://testserver")
    bad.post("/auth/login", json={"email": "view@salasarservices.com", "password": "wrong-password-123!"})
    return lead


def test_only_admins_can_read_the_log(env):
    _activity()
    assert login("mgr@salasarservices.com").get("/audit").status_code == 403
    assert login("view@salasarservices.com").get("/audit/export.csv").status_code == 403
    assert TestClient(app, base_url="http://testserver").get("/audit").status_code == 401


def test_filters_and_safe_summaries(env):
    lead = _activity()
    adm = login("adm@salasarservices.com")
    leads = adm.get("/audit", params={"category": "leads"}).json()
    assert [i["action"] for i in leads["items"]] == ["lead_updated", "lead_created"]
    upd = leads["items"][0]
    assert upd["summary"] == "changed Phone, Status" and upd["changes"]["status"] == {"from": "fresh", "to": "lost"}
    assert upd["entity_id"] == lead["lead_id"] and "private comment" not in str(leads)

    warn = adm.get("/audit", params={"category": "warnings"}).json()
    assert warn["total"] == 1 and warn["items"][0]["action"] == "login_failed" and warn["items"][0]["warning"] is True

    mine = adm.get("/audit", params={"actor": "MGR@salasarservices.com"}).json()
    assert mine["total"] >= 3 and {i["actor"] for i in mine["items"]} == {"mgr@salasarservices.com"}
    assert adm.get("/audit", params={"q": lead["lead_id"]}).json()["total"] == 2
    assert adm.get("/audit", params={"date_from": "2000-01-01", "date_to": "2000-01-02"}).json()["total"] == 0
    assert adm.get("/audit", params={"category": "nonsense"}).status_code == 422
    assert "mgr@salasarservices.com" in [a["email"] for a in adm.get("/audit/actors").json()]


def test_csv_export_is_spreadsheet_safe(env):
    _activity()
    r = login("adm@salasarservices.com").get("/audit/export.csv", params={"category": "leads"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"] and r.headers["cache-control"] == "no-store"
    text = r.content.decode("utf-8-sig")
    assert text.splitlines()[0].startswith("When (IST),Person,Email,Action")
    assert "Status: fresh → lost" in text and "private comment" not in text
    assert _cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and _cell("-5") == "'-5" and _cell("SL01DEC26") == "SL01DEC26"


def test_user_change_summaries_read_plainly():
    from app.audit import summary
    assert summary("user_updated", {"role": ["manager", "admin"]}) == "role manager → admin"
    assert summary("user_updated", {"is_active": False, "full_name": True}) == "deactivated, name changed"
    assert summary("user_updated", {"is_active": True}) == "reactivated"
    assert summary("comment_deleted", {"body": "private words"}) is None
