import re

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app import cli, security
from app.config import get_settings
from app.db import get_engine
from app.main import app
from app.models import AuditLog, Base, User
from tests.test_leads_api import PW, S, env, login, new_lead  # noqa: F401  (shared fixtures)

NEW_PW = "Brisk-Lantern-Quartz-82!"


def _create(adm, email="newbie@salasarservices.com", role="viewer", name="New Person"):
    r = adm.post("/users", json={"email": email, "role": role, "full_name": name})
    assert r.status_code == 201, r.text
    return r.json()


def test_only_admins_manage_users(env):
    for who in ("mgr@salasarservices.com", "view@salasarservices.com"):
        c = login(who)
        assert c.get("/users").status_code == 403
        assert c.post("/users", json={"email": "x@salasarservices.com", "role": "viewer"}).status_code == 403
    assert TestClient(app).get("/users").status_code == 401


def test_create_user_invite_then_sign_in(env):
    adm = login("adm@salasarservices.com")
    made = _create(adm)
    assert made["user"]["role"] == "viewer" and made["user"]["has_password"] is False and made["invite_token"]
    c = TestClient(app, base_url="http://testserver")
    assert c.post("/auth/login", json={"email": "newbie@salasarservices.com", "password": NEW_PW}).status_code == 401
    r = c.post("/auth/accept-invite", json={"token": made["invite_token"], "password": NEW_PW})
    assert r.status_code == 200
    assert c.post("/auth/login", json={"email": "newbie@salasarservices.com", "password": NEW_PW}).status_code == 200
    assert c.post("/auth/accept-invite", json={"token": made["invite_token"], "password": NEW_PW}).status_code == 400   # one use only
    with Session(env) as db:
        assert db.query(AuditLog).filter_by(action="user_created", entity_id="newbie@salasarservices.com").count() == 1


@pytest.mark.parametrize("bad", ["someone@gmail.com", "x@salasarservices.com.evil.com", "x@mail.salasarservices.com",
                                 "Name <x@salasarservices.com>", "not-an-email"])
def test_only_exact_company_addresses_accepted(env, bad):
    assert login("adm@salasarservices.com").post("/users", json={"email": bad, "role": "viewer"}).status_code == 422


def test_duplicate_email_rejected_case_insensitively(env):
    adm = login("adm@salasarservices.com")
    assert adm.post("/users", json={"email": "MGR@salasarservices.com", "role": "viewer"}).status_code == 409


def test_role_change_takes_effect_immediately_and_ends_sessions(env):
    adm, mgr = login("adm@salasarservices.com"), login("mgr@salasarservices.com")
    uid = next(u["id"] for u in adm.get("/users").json() if u["email"] == "mgr@salasarservices.com")
    assert new_lead(mgr).status_code == 201
    assert adm.patch(f"/users/{uid}", json={"role": "viewer"}).status_code == 200
    assert new_lead(mgr).status_code == 403                      # same cookie, new role
    assert mgr.post("/auth/refresh").status_code == 401           # old sessions are revoked


def test_deactivated_user_is_locked_out_and_can_return(env):
    adm, mgr = login("adm@salasarservices.com"), login("mgr@salasarservices.com")
    uid = next(u["id"] for u in adm.get("/users").json() if u["email"] == "mgr@salasarservices.com")
    assert adm.patch(f"/users/{uid}", json={"is_active": False}).status_code == 200
    assert mgr.get("/leads").status_code == 401
    fresh = TestClient(app, base_url="http://testserver")
    assert fresh.post("/auth/login", json={"email": "mgr@salasarservices.com", "password": PW}).status_code == 401
    assert adm.post(f"/users/{uid}/invite").status_code == 409     # reactivate first
    assert adm.patch(f"/users/{uid}", json={"is_active": True}).status_code == 200
    assert fresh.post("/auth/login", json={"email": "mgr@salasarservices.com", "password": PW}).status_code == 200


def test_admin_cannot_remove_own_access(env):
    adm = login("adm@salasarservices.com")
    me = next(u["id"] for u in adm.get("/users").json() if u["email"] == "adm@salasarservices.com")
    assert adm.patch(f"/users/{me}", json={"role": "viewer"}).status_code == 409
    assert adm.patch(f"/users/{me}", json={"is_active": False}).status_code == 409
    assert adm.post(f"/users/{me}/reset-authenticator").status_code == 409


def test_new_invite_replaces_the_old_one(env):
    adm = login("adm@salasarservices.com")
    made = _create(adm)
    again = adm.post(f"/users/{made['user']['id']}/invite").json()
    c = TestClient(app, base_url="http://testserver")
    assert c.post("/auth/accept-invite", json={"token": made["invite_token"], "password": NEW_PW}).status_code == 400
    assert c.post("/auth/accept-invite", json={"token": again["invite_token"], "password": NEW_PW}).status_code == 200


def test_unlock_after_too_many_failures(env):
    adm = login("adm@salasarservices.com")
    uid = next(u["id"] for u in adm.get("/users").json() if u["email"] == "mgr@salasarservices.com")
    c = TestClient(app, base_url="http://testserver")
    for _ in range(S.max_failed_attempts):
        c.post("/auth/login", json={"email": "mgr@salasarservices.com", "password": "wrong"})
    assert c.post("/auth/login", json={"email": "mgr@salasarservices.com", "password": PW}).status_code == 429
    assert next(u for u in adm.get("/users").json() if u["id"] == uid)["locked"] is True
    assert adm.post(f"/users/{uid}/unlock").json()["locked"] is False
    assert c.post("/auth/login", json={"email": "mgr@salasarservices.com", "password": PW}).status_code == 200


def test_authenticator_enrolment_and_admin_reset(env):
    adm = login("adm@salasarservices.com")
    uid = next(u["id"] for u in adm.get("/users").json() if u["email"] == "view@salasarservices.com")
    c = TestClient(app, base_url="http://testserver")
    creds = {"email": "view@salasarservices.com", "password": PW}
    assert c.post("/auth/totp/enrol", json={**creds, "password": "wrong"}).status_code == 401
    first = c.post("/auth/totp/enrol", json=creds).json()
    assert first["otpauth_uri"].startswith("otpauth://totp/") and c.post("/auth/totp/enrol", json=creds).json()["secret"] == first["secret"]
    assert c.post("/auth/totp/confirm", json={**creds, "totp_code": "000000"}).status_code == 401
    assert c.post("/auth/totp/confirm", json={**creds, "totp_code": pyotp.TOTP(first["secret"]).now()}).status_code == 200
    assert c.post("/auth/totp/enrol", json=creds).status_code == 409                       # already set up
    assert c.post("/auth/login", json=creds).status_code == 401                              # now needs the code
    assert c.post("/auth/login", json={**creds, "totp_code": pyotp.TOTP(first["secret"]).now()}).status_code == 200
    assert adm.post(f"/users/{uid}/reset-authenticator").json()["totp_enabled"] is False
    assert c.post("/auth/login", json=creds).status_code == 200                              # viewers may sign in without it again
    assert c.post("/auth/totp/enrol", json=creds).status_code == 200                         # and can re-enrol


def test_change_password(env):
    c = login("mgr@salasarservices.com")
    assert c.post("/auth/change-password", json={"current_password": "nope", "new_password": NEW_PW}).status_code == 401
    assert c.post("/auth/change-password", json={"current_password": PW, "new_password": "short"}).status_code == 422
    assert c.post("/auth/change-password", json={"current_password": PW, "new_password": PW}).status_code == 422
    assert c.post("/auth/change-password", json={"current_password": PW, "new_password": NEW_PW}).status_code == 200
    assert c.get("/leads").status_code == 401                                                # signed out everywhere
    fresh = TestClient(app, base_url="http://testserver")
    assert fresh.post("/auth/login", json={"email": "mgr@salasarservices.com", "password": PW}).status_code == 401
    assert fresh.post("/auth/login", json={"email": "mgr@salasarservices.com", "password": NEW_PW}).status_code == 200


@pytest.fixture
def blank(monkeypatch, tmp_path):
    """A brand-new database with no users, configured through the environment as in production."""
    monkeypatch.setenv("LEADBOX_DATABASE_URL", f"sqlite+pysqlite:///{tmp_path / 'boot.db'}")
    monkeypatch.setenv("LEADBOX_PASSWORD_PEPPER", "pepper")
    monkeypatch.setenv("LEADBOX_JWT_SECRET", "j" * 40)
    monkeypatch.setenv("LEADBOX_TOTP_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("LEADBOX_COOKIE_SECURE", "false")
    monkeypatch.setenv("LEADBOX_APP_URL", "https://leadbox.example")
    app.dependency_overrides.clear()
    get_engine.cache_clear()
    get_settings.cache_clear()
    Base.metadata.create_all(get_engine())
    yield
    get_engine.cache_clear()
    get_settings.cache_clear()


def test_first_admin_bootstrap_end_to_end(blank, capsys):
    assert cli.main(["bootstrap-admin", "--email", "aritra@salasarservices.com", "--name", "Aritra"]) == 0
    out = capsys.readouterr().out
    token = re.search(r"token=([\w-]+)", out).group(1)
    assert "https://leadbox.example/accept-invite?token=" in out

    c = TestClient(app, base_url="http://testserver")
    creds = {"email": "aritra@salasarservices.com", "password": NEW_PW}
    assert c.post("/auth/accept-invite", json={"token": token, "password": NEW_PW}).status_code == 200
    assert c.post("/auth/login", json=creds).status_code == 403                  # admins must set up the authenticator first
    secret = c.post("/auth/totp/enrol", json=creds).json()["secret"]
    assert c.post("/auth/totp/confirm", json={**creds, "totp_code": pyotp.TOTP(secret).now()}).status_code == 200
    assert c.post("/auth/login", json={**creds, "totp_code": pyotp.TOTP(secret).now()}).status_code == 200
    assert c.get("/users").json()[0]["email"] == "aritra@salasarservices.com"

    assert cli.main(["bootstrap-admin", "--email", "other@salasarservices.com"]) == 1   # only works once
    assert "already exists" in capsys.readouterr().err


def test_bootstrap_rejects_outside_addresses_and_plaintext_is_never_stored(blank, capsys):
    assert cli.main(["bootstrap-admin", "--email", "boss@gmail.com"]) == 2
    assert cli.main(["bootstrap-admin", "--email", "aritra@salasarservices.com"]) == 0
    token = re.search(r"token=([\w-]+)", capsys.readouterr().out).group(1)
    with Session(get_engine()) as db:
        from app.models import AuthToken
        stored = [t.token_hash for t in db.query(AuthToken).all()]
        assert token not in stored and security.hash_token(token) in stored
        assert db.query(User).count() == 1
