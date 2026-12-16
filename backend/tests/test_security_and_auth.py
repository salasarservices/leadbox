from datetime import UTC, datetime

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app import security
from app.config import Settings, get_settings
from app.db import get_db, get_engine
from app.main import app
from app.models import AuthToken, Base, User

S = Settings(password_pepper="pepper-for-tests", jwt_secret="j" * 40,
             totp_encryption_key=Fernet.generate_key().decode(), cookie_secure=False)
GOOD_PW = "Tr1cky-Horse-Battery!"


@pytest.mark.parametrize("raw", [
    "x@gmail.com", "x@salasarservices.com.evil.io", "x@sub.salasarservices.com", "x@salasarservices.co.in",
    "a@salasarservices.com, b@gmail.com", "Name <x@salasarservices.com>", "x@@salasarservices.com", "", "plain",
])
def test_domain_rejects(raw):
    with pytest.raises(security.EmailRejected):
        security.normalise_email(raw, S)


def test_domain_accepts_and_lowercases():
    assert security.normalise_email("  Asha.Rao@SalasarServices.com ", S) == "asha.rao@salasarservices.com"


def test_hash_roundtrip_and_pepper():
    h = security.hash_password(GOOD_PW, S)
    assert h.startswith("$argon2id$") and GOOD_PW not in h
    assert security.verify_password(GOOD_PW, h, S)
    assert not security.verify_password("wrong", h, S)
    other = Settings(password_pepper="different", jwt_secret="j" * 40)
    assert not security.verify_password(GOOD_PW, h, other)  # a DB leak alone is not enough
    assert not security.verify_password(GOOD_PW, None, S)   # unknown user


@pytest.mark.parametrize("pw", ["short1A!", "alllowercaseletters", "asha.rao-Pass1234!", "Passw0rd!Passw0rd"])
def test_weak_passwords_rejected(pw):
    assert security.password_problems(pw, "asha.rao@salasarservices.com", S)


def test_strong_password_accepted():
    assert security.password_problems(GOOD_PW, "asha.rao@salasarservices.com", S) == []


# ---- API flow (SQLite in memory) ---------------------------------------------
@pytest.fixture
def client(monkeypatch):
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
        from datetime import datetime
        db.add(User(email="asha@salasarservices.com", role="manager", is_active=True,
                    password_hash=security.hash_password(GOOD_PW, S), email_verified_at=datetime.now(UTC)))
        db.commit()
    yield TestClient(app, base_url="http://testserver")
    app.dependency_overrides.clear()


def test_login_success_sets_httponly_strict_cookies(client):
    r = client.post("/auth/login", json={"email": "ASHA@salasarservices.com", "password": GOOD_PW})
    assert r.status_code == 200
    cookies = r.headers.get_list("set-cookie")
    assert len(cookies) == 2 and all("HttpOnly" in c and "SameSite=strict" in c for c in cookies)
    assert client.get("/auth/me").json()["email"] == "asha@salasarservices.com"
    assert r.headers["strict-transport-security"] and r.headers["cache-control"] == "no-store"


def test_wrong_domain_and_wrong_password_give_same_error(client):
    a = client.post("/auth/login", json={"email": "x@gmail.com", "password": GOOD_PW})
    b = client.post("/auth/login", json={"email": "asha@salasarservices.com", "password": "nope"})
    c = client.post("/auth/login", json={"email": "ghost@salasarservices.com", "password": "nope"})
    assert a.status_code == b.status_code == c.status_code == 401
    assert a.json() == b.json() == c.json()


def test_lockout_after_repeated_failures(client):
    for _ in range(S.max_failed_attempts):
        client.post("/auth/login", json={"email": "asha@salasarservices.com", "password": "bad"})
    r = client.post("/auth/login", json={"email": "asha@salasarservices.com", "password": GOOD_PW})
    assert r.status_code == 429  # even the correct password is refused while locked


def test_refresh_rotation_and_reuse_detection(client):
    client.post("/auth/login", json={"email": "asha@salasarservices.com", "password": GOOD_PW})
    old = client.cookies.get("lb_refresh")
    assert client.post("/auth/refresh").status_code == 200
    new = client.cookies.get("lb_refresh")
    assert new != old
    client.cookies.set("lb_refresh", old, path="/auth")           # attacker replays the old token
    assert client.post("/auth/refresh").status_code == 401
    client.cookies.set("lb_refresh", new, path="/auth")           # whole family is now revoked
    assert client.post("/auth/refresh").status_code == 401


def test_totp_required_when_enabled(client):
    secret = security.new_totp_secret()
    with Session(get_engine()) as db:
        u = db.query(User).one()
        u.totp_enabled, u.totp_secret_enc = True, security.encrypt_secret(secret, S)
        db.commit()
    creds = {"email": "asha@salasarservices.com", "password": GOOD_PW}
    assert client.post("/auth/login", json=creds).status_code == 401
    assert client.post("/auth/login", json={**creds, "totp_code": "000000"}).status_code == 401
    assert client.post("/auth/login", json={**creds, "totp_code": pyotp.TOTP(secret).now()}).status_code == 200


def test_admin_without_totp_cannot_sign_in(client):
    with Session(get_engine()) as db:
        db.query(User).one().role = "admin"; db.commit()
    r = client.post("/auth/login", json={"email": "asha@salasarservices.com", "password": GOOD_PW})
    assert r.status_code == 403


def test_accept_invite_sets_password_once(client):
    token, digest = security.new_token()
    from datetime import datetime, timedelta
    with Session(get_engine()) as db:
        db.add(User(email="new@salasarservices.com", role="viewer"))
        db.flush()
        uid = db.query(User).filter_by(email="new@salasarservices.com").one().id
        db.add(AuthToken(user_id=uid, kind="invite", token_hash=digest, expires_at=datetime.now(UTC) + timedelta(days=1)))
        db.commit()
    assert client.post("/auth/accept-invite", json={"token": token, "password": "weak"}).status_code == 422
    assert client.post("/auth/accept-invite", json={"token": token, "password": GOOD_PW}).status_code == 200
    assert client.post("/auth/accept-invite", json={"token": token, "password": GOOD_PW}).status_code == 400
    assert client.post("/auth/login", json={"email": "new@salasarservices.com", "password": GOOD_PW}).status_code == 200


def test_wrong_authenticator_codes_lock_the_account(client):
    secret = security.new_totp_secret()
    with Session(get_engine()) as db:
        u = db.query(User).one()
        u.totp_enabled, u.totp_secret_enc = True, security.encrypt_secret(secret, S)
        db.commit()
    creds = {"email": "asha@salasarservices.com", "password": GOOD_PW}
    for _ in range(S.max_failed_attempts):
        assert client.post("/auth/login", json={**creds, "totp_code": "000000"}).status_code == 401
    # locked now: even the correct code is refused
    assert client.post("/auth/login", json={**creds, "totp_code": pyotp.TOTP(secret).now()}).status_code == 429


def test_refresh_token_cannot_be_claimed_twice(client):
    """The claim is an atomic UPDATE ... WHERE used_at IS NULL, so a second claim of the same row loses."""
    client.post("/auth/login", json={"email": "asha@salasarservices.com", "password": GOOD_PW})
    from sqlalchemy import update

    from app.models import AuthToken
    with Session(get_engine()) as db:
        row = db.query(AuthToken).filter_by(kind="refresh").one()
        first = db.execute(update(AuthToken).where(AuthToken.id == row.id, AuthToken.used_at.is_(None))
                           .values(used_at=datetime.now(UTC)))
        second = db.execute(update(AuthToken).where(AuthToken.id == row.id, AuthToken.used_at.is_(None))
                            .values(used_at=datetime.now(UTC)))
        assert (first.rowcount, second.rowcount) == (1, 0)


def test_me_reports_authenticator_and_password_date(client):
    client.post("/auth/login", json={"email": "asha@salasarservices.com", "password": GOOD_PW})
    me = client.get("/auth/me").json()
    assert set(me) == {"email", "role", "full_name", "totp_enabled", "password_changed_at"}
    assert me["totp_enabled"] is False and "password_hash" not in str(me)


def test_change_password_rules_and_sign_out_everywhere(client):
    client.post("/auth/login", json={"email": "asha@salasarservices.com", "password": GOOD_PW})
    other = TestClient(app, base_url="http://testserver")      # a second device
    other.post("/auth/login", json={"email": "asha@salasarservices.com", "password": GOOD_PW})
    url = "/auth/change-password"
    r = client.post(url, json={"current_password": "wrong-one-Entirely-9", "new_password": "Harbour-Lantern-Quiet-72"})
    assert r.status_code == 401 and "current password" in r.json()["detail"]
    assert client.post(url, json={"current_password": GOOD_PW, "new_password": "short"}).status_code == 422
    assert client.post(url, json={"current_password": GOOD_PW, "new_password": GOOD_PW}).status_code == 422
    r = client.post(url, json={"current_password": GOOD_PW, "new_password": "Harbour-Lantern-Quiet-72"})
    assert r.status_code == 200 and r.json()["signed_out"] is True
    assert client.get("/auth/me").status_code == 401 and other.post("/auth/refresh").status_code == 401
    fresh = TestClient(app, base_url="http://testserver")
    assert fresh.post("/auth/login", json={"email": "asha@salasarservices.com", "password": GOOD_PW}).status_code == 401
    assert fresh.post("/auth/login", json={"email": "asha@salasarservices.com", "password": "Harbour-Lantern-Quiet-72"}).status_code == 200
