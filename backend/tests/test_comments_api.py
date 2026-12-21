from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.models import AuditLog, Lead, LeadComment
from tests.test_leads_api import env, login, new_lead  # noqa: F401  (shared fixtures)


def _setup(env_engine=None):
    mgr, adm = login("mgr@salasarservices.com"), login("adm@salasarservices.com")
    pk = new_lead(mgr).json()["id"]
    return mgr, adm, pk


def _add(c, pk, text):
    r = c.post(f"/leads/{pk}/comments", json={"body": text})
    assert r.status_code == 201, r.text
    return r.json()


def test_manager_adds_comment_and_list_is_newest_first(env):
    mgr, _, pk = _setup()
    _add(mgr, pk, "first")
    _add(mgr, pk, "second")
    bodies = [c["body"] for c in mgr.get(f"/leads/{pk}/comments").json()]
    assert bodies == ["second", "first"]
    # lead detail shows the same order
    assert [c["body"] for c in mgr.get(f"/leads/{pk}").json()["comments"]] == ["second", "first"]


def test_viewer_reads_but_cannot_write(env):
    mgr, _, pk = _setup()
    cid = _add(mgr, pk, "hello")["id"]
    view = login("view@salasarservices.com")
    listed = view.get(f"/leads/{pk}/comments").json()
    assert len(listed) == 1 and not listed[0]["editable"] and not listed[0]["deletable"]
    assert view.post(f"/leads/{pk}/comments", json={"body": "x"}).status_code == 403
    assert view.patch(f"/leads/{pk}/comments/{cid}", json={"body": "x"}).status_code == 403
    assert view.delete(f"/leads/{pk}/comments/{cid}").status_code == 403


def test_blank_and_overlong_rejected(env):
    mgr, _, pk = _setup()
    assert mgr.post(f"/leads/{pk}/comments", json={"body": "   "}).status_code == 422
    assert mgr.post(f"/leads/{pk}/comments", json={"body": "x" * 5001}).status_code == 422


def test_manager_edits_only_newest_and_history_is_kept(env):
    mgr, _, pk = _setup()
    old = _add(mgr, pk, "older")["id"]
    new = _add(mgr, pk, "newer")["id"]
    flags = {c["id"]: c["editable"] for c in mgr.get(f"/leads/{pk}/comments").json()}
    assert flags == {new: True, old: False}
    assert mgr.patch(f"/leads/{pk}/comments/{old}", json={"body": "changed"}).status_code == 403
    r = mgr.patch(f"/leads/{pk}/comments/{new}", json={"body": "newer, corrected"})
    assert r.status_code == 200
    out = r.json()
    assert out["body"] == "newer, corrected"
    assert [e["previous_text"] for e in out["edits"]] == ["newer"]
    assert out["edits"][0]["edited_by"] == "mgr@salasarservices.com"


def test_unchanged_edit_is_a_noop(env):
    mgr, _, pk = _setup()
    cid = _add(mgr, pk, "same")["id"]
    r = mgr.patch(f"/leads/{pk}/comments/{cid}", json={"body": "  same  "})
    assert r.status_code == 200 and r.json()["edits"] == []


def test_admin_can_edit_any_comment(env):
    mgr, adm, pk = _setup()
    old = _add(mgr, pk, "older")["id"]
    _add(mgr, pk, "newer")
    r = adm.patch(f"/leads/{pk}/comments/{old}", json={"body": "older, fixed"})
    assert r.status_code == 200 and r.json()["body"] == "older, fixed"


def test_only_admin_deletes_and_text_goes_to_audit_log(env):
    mgr, adm, pk = _setup()
    cid = _add(mgr, pk, "sensitive words")["id"]
    mgr.patch(f"/leads/{pk}/comments/{cid}", json={"body": "sensitive words v2"})
    assert mgr.delete(f"/leads/{pk}/comments/{cid}").status_code == 403
    assert adm.delete(f"/leads/{pk}/comments/{cid}").status_code == 204
    assert adm.get(f"/leads/{pk}/comments").json() == []
    with Session(env) as db:
        row = db.query(AuditLog).filter_by(action="comment_deleted").one()
        assert row.detail["body"] == "sensitive words v2"
        assert row.detail["edits"] == ["sensitive words"]
        assert row.actor_email == "adm@salasarservices.com"


def test_hidden_legacy_comments_are_never_shown_or_editable(env):
    mgr, adm, pk = _setup()
    _add(mgr, pk, "visible")
    with Session(env) as db:
        lead = db.query(Lead).one()
        lead.comments.append(LeadComment(body="repeat", created_by="old", is_hidden=True,
                                         created_at=datetime.now(UTC) + timedelta(days=1)))
        db.commit()
        hidden_id = str(next(c.id for c in lead.comments if c.is_hidden))
    assert [c["body"] for c in mgr.get(f"/leads/{pk}/comments").json()] == ["visible"]
    assert adm.patch(f"/leads/{pk}/comments/{hidden_id}", json={"body": "x"}).status_code == 404
    assert adm.delete(f"/leads/{pk}/comments/{hidden_id}").status_code == 404


def test_archived_lead_blocks_comment_changes_but_allows_reading(env):
    mgr, adm, pk = _setup()
    cid = _add(mgr, pk, "before archive")["id"]
    assert adm.post(f"/leads/{pk}/archive").status_code == 200
    assert mgr.post(f"/leads/{pk}/comments", json={"body": "late"}).status_code == 409
    assert adm.patch(f"/leads/{pk}/comments/{cid}", json={"body": "late"}).status_code == 409
    assert adm.delete(f"/leads/{pk}/comments/{cid}").status_code == 409
    assert len(mgr.get(f"/leads/{pk}/comments").json()) == 1


def test_unknown_lead_and_comment_return_404(env):
    mgr, _, pk = _setup()
    missing = "00000000-0000-0000-0000-000000000001"
    assert mgr.get(f"/leads/{missing}/comments").status_code == 404
    assert mgr.patch(f"/leads/{pk}/comments/{missing}", json={"body": "x"}).status_code == 404


def test_requires_login(env):
    from fastapi.testclient import TestClient

    from app.main import app
    assert TestClient(app).get("/leads/00000000-0000-0000-0000-000000000001/comments").status_code == 401
