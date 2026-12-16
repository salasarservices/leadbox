import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.main import app
from app.models import Lead
from tests.test_leads_api import env, login, new_lead  # noqa: F401  (shared fixtures)


def _seed(mgr):
    """Nine live leads across Sep-Nov 2026 with known figures."""
    def mk(date, status, who=None, product=None, brokerage=None):
        kw = {"lead_date": date, "status": status}
        if who:
            kw["allocated_to_name"] = who
        if product:
            kw["product_type"] = product
        if brokerage is not None:
            kw["brokerage_received"] = brokerage
        r = new_lead(mgr, **kw)
        assert r.status_code == 201, r.text
        return r.json()
    return {
        "A": mk("2026-11-02", "fresh", product="Group health"),
        "B": mk("2026-11-03", "allocated", "Riya M.", "group  health"),
        "C": mk("2026-11-04", "interested", "Riya M.", "Fire policy", "1000"),
        "D": mk("2026-11-05", "closed", "Karan D.", "Group health", "5000.50"),
        "E": mk("2026-11-06", "lost", None, "Marine cargo", "200"),
        "F": mk("2026-10-02", "allocated", "Riya M.", "Group health", "100"),
        "G": mk("2026-10-03", "fresh"),
        "H": mk("2026-10-04", "interested", "Karan D.", "Fire policy"),
        "I": mk("2026-09-05", "closed", "Karan D.", "Group health"),
    }


def test_month_figures_and_comparison(env):
    mgr = login("mgr@salasarservices.com")
    _seed(mgr)
    r = mgr.get("/dashboard", params={"period": "month", "month": "2026-11"})
    assert r.status_code == 200
    d = r.json()
    assert d["period"]["label"] == "Nov 2026" and d["period"]["start"] == "2026-11-01" and d["period"]["end"] == "2026-11-30"
    assert (Decimal(d["created"]["value"]), Decimal(d["created"]["previous"])) == (5, 3)
    assert (Decimal(d["reached_interested"]["value"]), Decimal(d["reached_interested"]["previous"])) == (2, 1)
    assert (Decimal(d["closed"]["value"]), Decimal(d["closed"]["previous"])) == (1, 0)
    assert (Decimal(d["brokerage"]["value"]), Decimal(d["brokerage"]["previous"])) == (Decimal("6200.50"), Decimal("100"))
    assert [(s["stage"], s["count"]) for s in d["funnel"]] == [("Created", 5), ("Allocated", 3), ("Interested", 2), ("Closed", 1)]
    assert d["status_counts"] == {"fresh": 2, "allocated": 2, "interested": 2, "lost": 1, "closed": 2}


def test_monthly_series_covers_twelve_months(env):
    mgr = login("mgr@salasarservices.com")
    _seed(mgr)
    m = mgr.get("/dashboard", params={"month": "2026-11"}).json()["monthly"]
    assert len(m) == 12 and m[0]["month"] == "2025-12" and m[-1]["month"] == "2026-11"
    assert {p["month"]: p["count"] for p in m if p["count"]} == {"2026-09": 1, "2026-10": 3, "2026-11": 5}


def test_quarter_and_financial_year_windows(env):
    mgr = login("mgr@salasarservices.com")
    _seed(mgr)
    q = mgr.get("/dashboard", params={"period": "quarter", "month": "2026-11"}).json()
    assert Decimal(q["created"]["value"]) == 9 and Decimal(q["closed"]["value"]) == 2 and Decimal(q["created"]["previous"]) == 0
    assert q["period"]["start"] == "2026-09-01"
    f = mgr.get("/dashboard", params={"period": "fy", "month": "2026-11"}).json()
    assert f["period"]["label"] == "FY 2026-27 to date" and f["period"]["start"] == "2026-04-01"
    assert Decimal(f["created"]["value"]) == 9
    jan = mgr.get("/dashboard", params={"period": "fy", "month": "2027-01"}).json()   # January belongs to the FY that began the previous April
    assert jan["period"]["start"] == "2026-04-01" and jan["period"]["label"] == "FY 2026-27 to date"


def test_product_mix_merges_spellings_and_adds_up(env):
    mgr = login("mgr@salasarservices.com")
    _seed(mgr)
    mix = mgr.get("/dashboard", params={"month": "2026-11"}).json()["product_mix"]
    by = {s["name"]: (s["count"], s["percent"]) for s in mix}
    assert by == {"Group health": (3, 60.0), "Fire policy": (1, 20.0), "Marine cargo": (1, 20.0)}
    assert abs(sum(s["percent"] for s in mix) - 100) < 0.2


def test_team_load_counts_open_allocated_and_interested(env):
    mgr = login("mgr@salasarservices.com")
    _seed(mgr)
    team = {p["name"]: p["open_leads"] for p in mgr.get("/dashboard", params={"month": "2026-11"}).json()["team"]}
    assert team == {"Riya M.": 3, "Karan D.": 1}


def test_needs_attention_lists_only_stale_open_leads(env):
    mgr = login("mgr@salasarservices.com")
    leads = _seed(mgr)
    with Session(env) as db:
        db.get(Lead, uuid.UUID(leads["F"]["id"])).updated_at = datetime.now(UTC) - timedelta(days=10)    # open: shows
        db.get(Lead, uuid.UUID(leads["D"]["id"])).updated_at = datetime.now(UTC) - timedelta(days=30)    # closed: never shows
        db.commit()
    stale = mgr.get("/dashboard", params={"month": "2026-11"}).json()["needs_attention"]
    assert [(s["lead_id"], s["days"]) for s in stale] == [(leads["F"]["lead_id"], 10)]
    assert stale[0]["allocated_to"] == "Riya M." and stale[0]["status"] == "allocated"


def test_archived_leads_are_excluded(env):
    mgr, adm = login("mgr@salasarservices.com"), login("adm@salasarservices.com")
    leads = _seed(mgr)
    assert adm.post(f"/leads/{leads['E']['id']}/archive").status_code == 200
    d = adm.get("/dashboard", params={"month": "2026-11"}).json()
    assert Decimal(d["created"]["value"]) == 4 and d["status_counts"]["lost"] == 0


def test_recent_activity_shows_lead_events_without_text(env):
    mgr = login("mgr@salasarservices.com")
    leads = _seed(mgr)
    mgr.post(f"/leads/{leads['A']['id']}/comments", json={"body": "private words"})
    r = mgr.get("/dashboard", params={"month": "2026-11"})
    act = r.json()["recent_activity"]
    assert act[0]["action"] == "comment_added" and act[0]["lead_id"] == leads["A"]["lead_id"]
    assert "private words" not in r.text and all(e["action"] != "login_ok" for e in act) and len(act) <= 8


def test_empty_database_returns_zeros_not_errors(env):
    d = login("view@salasarservices.com").get("/dashboard", params={"month": "2026-11"}).json()
    assert Decimal(d["created"]["value"]) == 0 and d["product_mix"] == [] and d["team"] == [] and d["needs_attention"] == []
    assert [s["count"] for s in d["funnel"]] == [0, 0, 0, 0]


def test_viewer_can_read_and_bad_input_is_rejected(env):
    view = login("view@salasarservices.com")
    assert view.get("/dashboard").status_code == 200          # defaults to the current month
    assert view.get("/dashboard", params={"month": "2026-13"}).status_code == 422
    assert view.get("/dashboard", params={"period": "decade"}).status_code == 422


def test_requires_login(env):
    assert TestClient(app).get("/dashboard").status_code == 401
