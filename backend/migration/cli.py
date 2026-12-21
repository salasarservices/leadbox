"""Migration CLI.   python -m migration.cli export|load|reconcile

export     READ-ONLY. Reads MongoDB with find() only and writes an immutable NDJSON export + SHA-256 manifest.
           Requires LEADBOX_MONGO_RO_URI (a read-only MongoDB user). Never writes to MongoDB.
load       Reads the export and writes to the NEW PostgreSQL (LEADBOX_DATABASE_URL). Idempotent.
reconcile  Compares export-derived counts and policy checksums with the target. Exit code 1 on any difference.
authors    READ-ONLY. Tallies every author stamp in MongoDB (who wrote, edited, allocated, uploaded, archived).
           Reads only the author fields, never client details or files. `--match <username>` narrows it to one person.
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


AUTHOR_FIELDS = {"leadId": 1, "notes.createdBy": 1, "notes.editHistory.editedBy": 1,
                 "allocationHistory.editedBy": 1, "policyCopy.uploadedBy": 1, "archivedBy": 1}


def tally_authors(leads, archive, users, match: list[str] | None = None) -> tuple[dict, set]:
    """Count author stamps per kind. Pure function over documents, so it can be tested without MongoDB."""
    from collections import Counter

    from .authors import norm
    want = {norm(m) for m in match or []}
    kinds: dict[str, Counter] = {k: Counter() for k in (
        "comments written", "comment edits", "allocation changes", "policy copies uploaded",
        "leads archived", "archive records", "users created")}
    touched: set[str] = set()

    def hit(stamp, kind, lead_id=None):
        if not isinstance(stamp, str) or not stamp.strip():
            return
        if want and norm(stamp) not in want:
            return
        kinds[kind][stamp.strip()] += 1
        if lead_id:
            touched.add(str(lead_id))

    for d in leads:
        lid = d.get("leadId")
        for n in d.get("notes") or []:
            if isinstance(n, dict):
                hit(n.get("createdBy"), "comments written", lid)
                for e in n.get("editHistory") or []:
                    if isinstance(e, dict):
                        hit(e.get("editedBy"), "comment edits", lid)
        for a in d.get("allocationHistory") or []:
            if isinstance(a, dict):
                hit(a.get("editedBy"), "allocation changes", lid)
        if isinstance(d.get("policyCopy"), dict):
            hit(d["policyCopy"].get("uploadedBy"), "policy copies uploaded", lid)
        hit(d.get("archivedBy"), "leads archived", lid)
    for d in archive:
        hit(d.get("archivedBy"), "archive records", d.get("leadId"))
    for d in users:
        hit(d.get("createdBy"), "users created")
    return kinds, touched


def cmd_authors(match: list[str] | None) -> int:
    from pymongo import MongoClient
    uri = os.environ.get("LEADBOX_MONGO_RO_URI")
    if not uri:
        print("Set LEADBOX_MONGO_RO_URI to a read-only MongoDB connection string.", file=sys.stderr)
        return 2
    db = MongoClient(uri, serverSelectionTimeoutMS=10000)[DB_NAME]
    kinds, touched = tally_authors(
        db[COLLECTIONS["leads"]].find({}, AUTHOR_FIELDS),               # find() only, author fields only
        db[COLLECTIONS["archive"]].find({}, {"leadId": 1, "archivedBy": 1}),
        db[COLLECTIONS["users"]].find({}, {"createdBy": 1}), match)
    print(f"Author stamps in MongoDB{' for ' + ', '.join(match) if match else ''}:")
    for kind, counter in kinds.items():
        total = sum(counter.values())
        detail = ", ".join(f"{s!r} x{n}" for s, n in counter.most_common()) or "none"
        print(f"  {kind:<24} {total:>5}   ({detail})")
    print(f"  {'leads touched':<24} {len(touched):>5}")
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


def _user_map(path: Path | None) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path else {}


def _expected(src: Path, user_map: dict | None = None) -> dict:
    from .authors import AuthorMap, count_by_author
    from .transform import transform_archive, transform_lead
    authors = AuthorMap(user_map or {})
    bundles = []
    exp = {"leads": 0, "comments": 0, "comment_edits": 0, "allocations": 0, "policy_files": 0,
           "archive_snapshots": sum(1 for _ in _read(src / "archive.ndjson")), "lead_ids": set()}
    for doc in _read(src / "leads.ndjson"):
        b = authors.apply(transform_lead(doc))
        bundles.append(b)
        exp["leads"] += 1
        exp["comments"] += len(b.comments)
        exp["visible_comments"] = exp.get("visible_comments", 0) + sum(1 for c in b.comments if not c["is_hidden"])
        exp["comment_edits"] += sum(len(c["edits"]) for c in b.comments)
        exp["allocations"] += len(b.allocations)
        exp["policy_files"] += 1 if b.policy else 0
        exp["lead_ids"].add(b.lead["lead_id"])
    archive = [authors.apply_archive(transform_archive(d)) for d in _read(src / "archive.ndjson")]
    exp["by_author"] = {who: dict(k) for who, k in count_by_author((bundles, archive)).items()}
    return exp


def cmd_load(src: Path, blobs: Path, email_map_file: Path | None) -> int:
    from sqlalchemy.orm import Session

    from app.db import get_engine
    from app.models import Base

    from .authors import AuthorMap
    from .load import LocalBlobStore, load_archive, load_lead, load_user
    from .transform import transform_archive, transform_lead, transform_user

    _verify_export(src)
    email_map = _user_map(email_map_file)
    authors = AuthorMap(email_map)
    store = LocalBlobStore(blobs)  # swap for the GCS store in staging/production
    Base.metadata.create_all(get_engine())  # dev convenience; production uses Alembic
    counts: dict[str, int] = {}
    with Session(get_engine()) as db:
        for doc in _read(src / "leads.ndjson"):
            b = authors.apply(transform_lead(doc))
            for w in b.warnings:
                print(f"WARN {b.lead['lead_id']}: {w}")
            result = load_lead(db, b, store)
            counts[result] = counts.get(result, 0) + 1
        for doc in _read(src / "archive.ndjson"):
            load_archive(db, authors.apply_archive(transform_archive(doc)))
        for doc in _read(src / "users.ndjson"):
            row, problem = transform_user(doc, email_map)
            print(f"WARN {problem}") if problem else load_user(db, row)
        db.commit()
    print("Authors found in the old data (who each record now belongs to):", *authors.report(), sep="\n")
    print(f"Leads: {counts}. Load complete. Run `reconcile` with the same --user-map next.")
    return 0


def cmd_reconcile(src: Path, blobs: Path, user_map_file: Path | None = None) -> int:
    from sqlalchemy.orm import Session

    from app.db import get_engine

    from .load import LocalBlobStore, reconcile

    _verify_export(src)
    with Session(get_engine()) as db:
        fails = reconcile(db, _expected(src, _user_map(user_map_file)), LocalBlobStore(blobs))
    print("RECONCILIATION PASSED" if not fails else "RECONCILIATION FAILED:\n  " + "\n  ".join(fails))
    return 1 if fails else 0


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export")
    e.add_argument("--out", type=Path, required=True)
    au = sub.add_parser("authors")
    au.add_argument("--match", action="append", help="Only count this stamp (repeatable), e.g. --match first.last")
    for name in ("load", "reconcile"):
        s = sub.add_parser(name)
        s.add_argument("--src", type=Path, required=True)
        s.add_argument("--blobs", type=Path, required=True)
        s.add_argument("--user-map", "--email-map", dest="email_map", type=Path,
                       help="JSON {legacy_username: email, or {email, full_name, aliases}}. Keep it out of git (*.local.json)")
    a = p.parse_args()
    if a.cmd == "export":
        return cmd_export(a.out)
    if a.cmd == "authors":
        return cmd_authors(a.match)
    if a.cmd == "load":
        return cmd_load(a.src, a.blobs, a.email_map)
    return cmd_reconcile(a.src, a.blobs, a.email_map)


if __name__ == "__main__":
    sys.exit(main())
