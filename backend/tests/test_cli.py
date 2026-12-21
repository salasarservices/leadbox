"""bootstrap-admin: prints the link on a trusted machine, or puts it in Secret Manager (never in job logs)."""
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import cli
from app.config import get_settings
from app.db import get_engine
from app.models import AuthToken, Base, User


@pytest.fixture
def db(monkeypatch):
    monkeypatch.setenv("LEADBOX_DATABASE_URL", "sqlite+pysqlite:///:memory:")
    get_engine.cache_clear(); get_settings.cache_clear()
    Base.metadata.create_all(get_engine())
    yield get_engine()
    get_engine.cache_clear(); get_settings.cache_clear()


def test_prints_a_link_with_the_given_address(db, capsys):
    assert cli.main(["bootstrap-admin", "--email", "Boss@salasarservices.com", "--base-url", "https://leadbox.example/"]) == 0
    out = capsys.readouterr().out
    assert "https://leadbox.example/accept-invite?token=" in out
    with Session(db) as s:
        assert s.scalar(select(User.role).where(User.email == "boss@salasarservices.com")) == "admin"
    assert cli.main(["bootstrap-admin", "--email", "other@salasarservices.com"]) == 1   # only ever once


def test_to_secret_keeps_the_link_out_of_the_output(db, capsys, monkeypatch):
    stored = {}
    monkeypatch.setattr(cli, "store_in_secret", lambda sid, payload: stored.update(sid=sid, link=payload) or f"projects/p/secrets/{sid}/versions/1")
    assert cli.main(["bootstrap-admin", "--email", "boss@salasarservices.com", "--base-url", "https://x.run.app",
                     "--to-secret", "leadbox-dev-bootstrap-link"]) == 0
    out = capsys.readouterr().out
    assert stored["sid"] == "leadbox-dev-bootstrap-link" and stored["link"].startswith("https://x.run.app/accept-invite?token=")
    assert "token=" not in out and "versions/1" in out


def test_nothing_is_saved_if_the_secret_cannot_be_written(db, monkeypatch):
    def boom(*_):
        raise RuntimeError("permission denied")
    monkeypatch.setattr(cli, "store_in_secret", boom)
    with pytest.raises(RuntimeError):
        cli.main(["bootstrap-admin", "--email", "boss@salasarservices.com", "--to-secret", "s"])
    with Session(db) as s:
        assert s.scalar(select(User)) is None and s.scalar(select(AuthToken)) is None


def test_rejects_other_domains(db):
    assert cli.main(["bootstrap-admin", "--email", "boss@gmail.com"]) == 2
