import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.main import app
from app.models import AuditLog
from app.storage import LocalBlobStore, get_store, policy_key
from tests.test_leads_api import env, login, new_lead  # noqa: F401  (shared fixtures)

PDF = b"%PDF-1.4\n%synthetic test file\n" + b"x" * 200
PNG = b"\x89PNG\r\n\x1a\n" + b"y" * 100


@pytest.fixture
def store(tmp_path, env):
    s = LocalBlobStore(tmp_path / "blobs")
    app.dependency_overrides[get_store] = lambda: s
    return s


def _closed(mgr):
    return new_lead(mgr, status="closed").json()["id"]


def _put(c, pk, data=PDF, name="policy.pdf", mime="application/pdf"):
    return c.put(f"/leads/{pk}/policy", files={"file": (name, data, mime)})


def test_upload_download_roundtrip_with_integrity_and_audit(env, store):
    mgr = login("mgr@salasarservices.com")
    pk = _closed(mgr)
    r = _put(mgr, pk)
    assert r.status_code == 200
    info = r.json()
    assert info["mime_type"] == "application/pdf" and info["size_bytes"] == len(PDF) and len(info["sha256"]) == 64
    d = mgr.get(f"/leads/{pk}/policy/download")
    assert d.status_code == 200 and d.content == PDF
    assert d.headers["x-content-type-options"] == "nosniff" and "attachment" in d.headers["content-disposition"]
    assert mgr.get(f"/leads/{pk}/policy").json()["file_name"] == "policy.pdf"
    assert [x["file_name"] for x in mgr.get(f"/leads/{pk}").json()["documents"]] == ["policy.pdf"]
    with Session(env) as db:
        actions = {a.action for a in db.query(AuditLog).all()}
    assert {"policy_uploaded", "policy_downloaded"} <= actions


def test_viewer_can_download_but_not_change(store):
    mgr, view = login("mgr@salasarservices.com"), login("view@salasarservices.com")
    pk = _closed(mgr)
    _put(mgr, pk)
    assert view.get(f"/leads/{pk}/policy/download").content == PDF
    assert _put(view, pk).status_code == 403
    assert view.delete(f"/leads/{pk}/policy").status_code == 403


def test_only_closed_leads_accept_a_policy_copy(store):
    mgr = login("mgr@salasarservices.com")
    pk = new_lead(mgr, status="interested").json()["id"]
    assert _put(mgr, pk).status_code == 409


def test_file_type_is_checked_from_content_not_name_or_claim(store):
    mgr = login("mgr@salasarservices.com")
    pk = _closed(mgr)
    assert _put(mgr, pk, data=b"MZ\x90\x00 not a pdf", name="policy.pdf", mime="application/pdf").status_code == 415
    assert _put(mgr, pk, data=b"<html><script>alert(1)</script>", name="x.pdf", mime="application/pdf").status_code == 415
    ok = _put(mgr, pk, data=PNG, name="scan", mime="application/octet-stream")
    assert ok.status_code == 200 and ok.json()["mime_type"] == "image/png" and ok.json()["file_name"] == "scan.png"


def test_size_limit(store):
    from tests.test_leads_api import S  # the API uses this shared settings object in tests
    mgr = login("mgr@salasarservices.com")
    pk = _closed(mgr)
    big = b"%PDF-" + b"0" * (1024 * 1024 + 10)
    old, S.policy_max_mb = S.policy_max_mb, 1
    try:
        assert _put(mgr, pk, data=big).status_code == 413
    finally:
        S.policy_max_mb = old


def test_replacing_keeps_one_file_and_removes_the_old_blob(store):
    mgr = login("mgr@salasarservices.com")
    pk = _closed(mgr)
    first = _put(mgr, pk).json()
    old_key = policy_key("SL01NOV26", first["sha256"], "policy.pdf")
    assert store.get(old_key) == PDF
    second = _put(mgr, pk, data=PNG, name="new.png", mime="image/png")
    assert second.status_code == 200
    assert mgr.get(f"/leads/{pk}/policy/download").content == PNG
    assert len(mgr.get(f"/leads/{pk}").json()["documents"]) == 1
    with pytest.raises(FileNotFoundError):
        store.get(old_key)


def test_delete_removes_record_and_file(store):
    mgr = login("mgr@salasarservices.com")
    pk = _closed(mgr)
    info = _put(mgr, pk).json()
    assert mgr.delete(f"/leads/{pk}/policy").status_code == 204
    assert mgr.get(f"/leads/{pk}/policy").status_code == 404
    with pytest.raises(FileNotFoundError):
        store.get(policy_key("SL01NOV26", info["sha256"], "policy.pdf"))
    assert mgr.delete(f"/leads/{pk}/policy").status_code == 404


def test_tampered_file_fails_integrity_check(store):
    mgr = login("mgr@salasarservices.com")
    pk = _closed(mgr)
    info = _put(mgr, pk).json()
    store.put(policy_key("SL01NOV26", info["sha256"], "policy.pdf"), PDF + b"tampered", "application/pdf")
    assert mgr.get(f"/leads/{pk}/policy/download").status_code == 500


def test_archived_lead_blocks_changes(store):
    mgr, adm = login("mgr@salasarservices.com"), login("adm@salasarservices.com")
    pk = _closed(mgr)
    _put(mgr, pk)
    adm.post(f"/leads/{pk}/archive")
    assert _put(mgr, pk).status_code == 409
    assert mgr.delete(f"/leads/{pk}/policy").status_code == 409
    assert mgr.get(f"/leads/{pk}/policy/download").status_code == 200


def test_storage_keys_cannot_escape_the_folder(tmp_path):
    s = LocalBlobStore(tmp_path / "blobs")
    with pytest.raises(ValueError):
        s.put("../evil.txt", b"x", "text/plain")


def test_requires_login(store):
    assert TestClient(app).get("/leads/00000000-0000-0000-0000-000000000001/policy").status_code == 401
