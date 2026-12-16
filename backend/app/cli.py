"""Command-line tools.   python -m app.cli bootstrap-admin --email you@salasarservices.com

Run this from a trusted machine, not as a Cloud Run job: the one-time link is printed to the terminal and a job's
output is stored in Cloud Logging."""
from __future__ import annotations

import argparse
import sys

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import security
from .config import get_settings
from .db import get_engine
from .models import AuditLog, User
from .users import issue_invite


def bootstrap_admin(email_raw: str, name: str | None, hours: int) -> int:
    s = get_settings()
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
        db.commit()
    print(f"\nFirst administrator created: {email}")
    print(f"This link works once and expires in {hours} hour(s). Open it, choose a password, then set up the authenticator app.\n")
    print(invite.invite_url or f"Token (add it to /accept-invite?token=): {invite.invite_token}")
    print()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bootstrap-admin", help="Create the first administrator and print a one-time set-up link.")
    b.add_argument("--email", required=True)
    b.add_argument("--name")
    b.add_argument("--hours", type=int, default=24, help="How long the link stays valid (default 24).")
    a = ap.parse_args(argv)
    return bootstrap_admin(a.email, a.name, a.hours)


if __name__ == "__main__":
    raise SystemExit(main())
