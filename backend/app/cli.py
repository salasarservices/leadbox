"""Command-line tools.   python -m app.cli bootstrap-admin --email you@salasarservices.com

From a trusted machine the one-time link is printed. In Google Cloud, where the database has no public address, run it
as the bootstrap Cloud Run job with --to-secret: the link goes into Secret Manager instead, because a job's output is
kept in Cloud Logging. Read it once, then delete the secret version."""
from __future__ import annotations

import argparse
import base64
import sys

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import security
from .config import get_settings
from .db import get_engine
from .models import AuditLog, User
from .users import issue_invite


def store_in_secret(secret_id: str, payload: str) -> str:
    """Add `payload` as a new version of an existing Secret Manager secret. Returns the version name."""
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    creds, project = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    name = secret_id if secret_id.startswith("projects/") else f"projects/{project}/secrets/{secret_id}"
    r = AuthorizedSession(creds).post(f"https://secretmanager.googleapis.com/v1/{name}:addVersion",
                                      json={"payload": {"data": base64.b64encode(payload.encode()).decode()}}, timeout=30)
    r.raise_for_status()
    return r.json()["name"]


def bootstrap_admin(email_raw: str, name: str | None, hours: int, base_url: str | None = None,
                    to_secret: str | None = None) -> int:
    s = get_settings()
    if base_url:
        s = s.model_copy(update={"app_url": base_url})
    try:
        email = security.normalise_email(email_raw, s)
    except security.EmailRejected as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return 2
    with Session(get_engine()) as db:
        if db.scalar(select(func.count()).select_from(User).where(User.role == "admin")):
            print("FAILED: an administrator already exists. Use the Users screen to invite more people.", file=sys.stderr)
            return 1
        user = db.scalar(select(User).where(User.email == email)) or User(email=email, created_by="bootstrap")
        user.role, user.is_active = "admin", True
        user.full_name = name or user.full_name
        db.add(user)
        db.flush()
        invite = issue_invite(db, user, s, hours=hours)
        db.add(AuditLog(actor_email="bootstrap", action="admin_bootstrapped", entity="user", entity_id=email, detail={}))
        link = invite.invite_url or f"Token (add it to /accept-invite?token=): {invite.invite_token}"
        if to_secret:   # store first; if that fails nothing is committed and the command can simply be run again
            version = store_in_secret(to_secret, link)
            db.commit()
            print(f"First administrator created: {email}. The one-time link (valid {hours} h) is in {version}.")
            return 0
        db.commit()
    print(f"\nFirst administrator created: {email}")
    print(f"This link works once and expires in {hours} hour(s). Open it, choose a password, then set up the authenticator app.\n")
    print(link)
    print()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bootstrap-admin", help="Create the first administrator and print a one-time set-up link.")
    b.add_argument("--email", required=True)
    b.add_argument("--name")
    b.add_argument("--hours", type=int, default=24, help="How long the link stays valid (default 24).")
    b.add_argument("--base-url", help="The app's address, used to build the link (default: LEADBOX_APP_URL).")
    b.add_argument("--to-secret", help="Put the link in this Secret Manager secret instead of printing it.")
    a = ap.parse_args(argv)
    return bootstrap_admin(a.email, a.name, a.hours, a.base_url, a.to_secret)


if __name__ == "__main__":
    raise SystemExit(main())
