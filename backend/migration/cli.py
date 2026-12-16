"""Migration CLI.   python -m migration.cli export|load|reconcile

export     READ-ONLY. Reads MongoDB with find() only and writes an immutable NDJSON export + SHA-256 manifest.
           Requires LEADBOX_MONGO_RO_URI (a read-only MongoDB user). Never writes to MongoDB.
load       Reads the export and writes to the NEW PostgreSQL (LEADBOX_DATABASE_URL). Idempotent.
reconcile  Compares export-derived counts and policy checksums with the target. Exit code 1 on any difference.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from bson import json_util

COLLECTIONS = {"leads": "leads", "users": "leadbox-users", "archive": "lead-archive"}
DB_NAME = "sal-leads"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_export(out: Path) -> int:
    from pymongo import MongoClient
    uri = os.environ.get("LEADBOX_MONGO_RO_URI")
    if not uri:
        print("Set LEADBOX_MONGO_RO_URI to a read-only MongoDB connection string.", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=False)  # refuse to overwrite an earlier export
    db = MongoClient(uri, serverSelectionTimeoutMS=10000)[DB_NAME]
    manifest = {}
    for key, coll in COLLECTIONS.items():
        path = out / f"{key}.ndjson"
        n = 0
        with path.open("w", encoding="utf-8") as f:
            for doc in db[coll].find({}):  # find() only
                f.write(json_util.dumps(doc) + "\n")
                n += 1
        manifest[key] = {"file": path.name, "count": n, "sha256": _sha256(path)}
        path.chmod(0o444)
        print(f"{coll}: {n} documents")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return 0


def _read(path: Path):
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json_util.loads(line)


def _verify_export(src: Path) -> dict:
    manifest = json.loads((src / "manifest.json").read_text())
    for m in manifest.values():
        if _sha256(src / m["file"]) != m["sha256"]:
            raise SystemExit(f"Export file {m['file']} does not match its manifest checksum. Aborting.")
    return manifest


def _expected(src: Path) -> dict:
    from .transform import transform_lead
    exp = {"leads": 0, "comments": 0, "comment_edits": 0, "allocations": 0, "policy_files": 0,
           "archive_snapshots": sum(1 for _ in _read(src / "archive.ndjson")), "lead_ids": set()}
    for doc in _read(src / "leads.ndjson"):
        b = transform_lead(doc)
        exp["leads"] += 1
        exp["comments"] += len(b.comments)
        exp["visible_comments"] = exp.get("visible_comments", 0) + sum(1 for c in b.comments if not c["is_hidden"])
        exp["comment_edits"] += sum(len(c["edits"]) for c in b.comments)
        exp["allocations"] += len(b.allocations)
        exp["policy_files"] += 1 if b.policy else 0
        exp["lead_ids"].add(b.lead["lead_id"])
    return exp


def cmd_load(src: Path, blobs: Path, email_map_file: Path | None) -> int:
    from sqlalchemy.orm import Session

    from app.db import get_engine
    from app.models import Base

    from .load import LocalBlobStore, load_archive, load_lead, load_user
    from .transform import transform_archive, transform_lead, transform_user

    _verify_export(src)
    email_map = json.loads(email_map_file.read_text()) if email_map_file else {}
    store = LocalBlobStore(blobs)  # swap for the GCS store in staging/production
    Base.metadata.create_all(get_engine())  # dev convenience; production uses Alembic
    counts: dict[str, int] = {}
    with Session(get_engine()) as db:
        for doc in _read(src / "leads.ndjson"):
            b = transform_lead(doc)
            for w in b.warnings:
                print(f"WARN {b.lead['lead_id']}: {w}")
            result = load_lead(db, b, store)
            counts[result] = counts.get(result, 0) + 1
        for doc in _read(src / "archive.ndjson"):
            load_archive(db, transform_archive(doc))
        for doc in _read(src / "users.ndjson"):
            row, problem = transform_user(doc, email_map)
            print(f"WARN {problem}") if problem else load_user(db, row)
        db.commit()
    print(f"Leads: {counts}. Load complete. Run `reconcile` next.")
    return 0


def cmd_reconcile(src: Path, blobs: Path) -> int:
    from sqlalchemy.orm import Session

    from app.db import get_engine

    from .load import LocalBlobStore, reconcile

    _verify_export(src)
    with Session(get_engine()) as db:
        fails = reconcile(db, _expected(src), LocalBlobStore(blobs))
    print("RECONCILIATION PASSED" if not fails else "RECONCILIATION FAILED:\n  " + "\n  ".join(fails))
    return 1 if fails else 0


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export")
    e.add_argument("--out", type=Path, required=True)
    for name in ("load", "reconcile"):
        s = sub.add_parser(name)
        s.add_argument("--src", type=Path, required=True)
        s.add_argument("--blobs", type=Path, required=True)
        if name == "load":
            s.add_argument("--email-map", type=Path, help="JSON {legacy_username: email@salasarservices.com}")
    a = p.parse_args()
    if a.cmd == "export":
        return cmd_export(a.out)
    if a.cmd == "load":
        return cmd_load(a.src, a.blobs, a.email_map)
    return cmd_reconcile(a.src, a.blobs)


if __name__ == "__main__":
    sys.exit(main())
