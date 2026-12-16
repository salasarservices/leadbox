"""READ-ONLY inventory of the live MongoDB. Prints aggregate facts only (no names, phones, emails or comment text).

    set LEADBOX_MONGO_RO_URI first (see README), then:  python -m migration.inventory
"""
from __future__ import annotations

import base64
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime

DB = "sal-leads"


def tname(v) -> str:
    return type(v).__name__


def field_report(docs: list[dict], label: str) -> None:
    present: Counter = Counter()
    types: dict[str, Counter] = defaultdict(Counter)
    for d in docs:
        for k, v in d.items():
            present[k] += 1
            types[k][tname(v)] += 1
    print(f"\n== {label}: {len(docs)} documents, fields ==")
    for k in sorted(present):
        print(f"  {k:<22} in {present[k]:>4}/{len(docs)}  types={dict(types[k])}")


def main() -> int:
    uri = os.environ.get("LEADBOX_MONGO_RO_URI")
    if not uri:
        print("Set LEADBOX_MONGO_RO_URI first.", file=sys.stderr)
        return 2
    from pymongo import MongoClient
    db = MongoClient(uri, serverSelectionTimeoutMS=15000)[DB]
    leads = list(db["leads"].find({}))     # find() only: nothing is written
    users = list(db["leadbox-users"].find({}, {"passwordHash": 0, "passwordPlain": 0}))
    archive = list(db["lead-archive"].find({}))

    field_report(leads, "leads")
    field_report(users, "leadbox-users")
    field_report(archive, "lead-archive")

    print("\n== leads: value distributions ==")
    print("  leadStatus  :", dict(Counter(str(d.get("leadStatus")) for d in leads)))
    print("  productType :", dict(Counter(str(d.get("productType")) for d in leads)))
    print("  isArchived  :", dict(Counter(str(d.get("isArchived")) for d in leads)))
    print("  schemaVersion:", dict(Counter(str(d.get("schemaVersion")) for d in leads)))
    ids = [str(d.get("leadId")) for d in leads]
    print(f"  leadId unique: {len(set(ids)) == len(ids)}  (dupes: {[k for k, c in Counter(ids).items() if c > 1][:5]})")
    dates = [d["leadDate"] for d in leads if isinstance(d.get("leadDate"), datetime)]
    if dates:
        print(f"  leadDate range: {min(dates):%d %b %Y} to {max(dates):%d %b %Y}")
    print("  allocated-to distinct names:", len({(d.get("allocatedTo") or {}).get("displayName") for d in leads}))

    print("\n== comments (notes) ==")
    notes = [n for d in leads for n in (d.get("notes") or [])]
    per_lead = Counter(len(d.get("notes") or []) for d in leads)
    print(f"  total notes: {len(notes)}   leads with 0 notes: {per_lead.get(0, 0)}   max on one lead: {max(per_lead) if per_lead else 0}")
    print(f"  notes with noteId: {sum(1 for n in notes if n.get('noteId'))}/{len(notes)}   (legacy without id: {sum(1 for n in notes if not n.get('noteId'))})")
    print(f"  edited notes: {sum(1 for n in notes if n.get('editHistory'))}   total edit entries: {sum(len(n.get('editHistory') or []) for n in notes)}")
    print(f"  note keys seen: {sorted({k for n in notes for k in n})}")
    print(f"  createdBy distinct: {len({n.get('createdBy') for n in notes})}   longest note: {max((len(str(n.get('text') or '')) for n in notes), default=0)} chars")
    dup = Counter((str(d['_id']), n.get('text')) for d in leads for n in (d.get('notes') or []))
    print(f"  duplicate-text notes within a lead: {sum(c - 1 for c in dup.values() if c > 1)}")

    print("\n== allocation history ==")
    hist = [h for d in leads for h in (d.get("allocationHistory") or [])]
    print(f"  entries: {len(hist)}   leads with history: {sum(1 for d in leads if d.get('allocationHistory'))}")
    print(f"  entry keys: {sorted({k for h in hist for k in h})}")

    print("\n== policy copies ==")
    sizes, mimes, bad = [], Counter(), 0
    for d in leads:
        pc = d.get("policyCopy")
        if not pc:
            continue
        mimes[str(pc.get("mimeType"))] += 1
        try:
            sizes.append(len(base64.b64decode(pc.get("data") or "")))
        except Exception:
            bad += 1
    print(f"  leads with a file: {len(sizes) + bad}   undecodable: {bad}   types: {dict(mimes)}")
    if sizes:
        print(f"  total {sum(sizes)/1e6:.2f} MB   largest {max(sizes)/1e6:.2f} MB   smallest {min(sizes)/1e3:.1f} kB")
    print(f"  closed leads without a file: {sum(1 for d in leads if str(d.get('leadStatus')).lower() == 'closed' and not d.get('policyCopy'))}")
    print(f"  non-closed leads WITH a file: {sum(1 for d in leads if str(d.get('leadStatus')).lower() != 'closed' and d.get('policyCopy'))}")

    print("\n== data quality ==")
    for f in ("companyName", "contactName", "contactEmail", "contactPhone", "productType", "brokerageReceived", "netPremium"):
        print(f"  {f:<18} missing/blank: {sum(1 for d in leads if d.get(f) in (None, ''))}")
    print(f"  brokerage as non-number: {sum(1 for d in leads if d.get('brokerageReceived') is not None and not isinstance(d.get('brokerageReceived'), (int, float)))}")
    print(f"  netPremium as non-number: {sum(1 for d in leads if d.get('netPremium') is not None and not isinstance(d.get('netPremium'), (int, float)))}")
    phones = Counter(str(d.get("contactPhone")).strip() for d in leads if d.get("contactPhone"))
    print(f"  repeated phone numbers: {sum(1 for c in phones.values() if c > 1)}")

    print("\n== users ==")
    print(f"  count: {len(users)}   roles: {dict(Counter(u.get('role') for u in users))}   active: {sum(1 for u in users if u.get('isActive', True))}")
    print("\nDone. Nothing was written to MongoDB.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # short, readable error; never print the connection string
        name = type(exc).__name__
        text = str(exc).splitlines()[0][:300] if str(exc) else ""
        print(f"\nFAILED: {name}: {text}", file=sys.stderr)
        hints = {
            "OperationFailure": "Atlas rejected the login or the permission. Usually a wrong/expired password, or the user has not finished deploying.",
            "ServerSelectionTimeoutError": "Could not reach Atlas. Check internet/VPN, or the IP Access List.",
            "ConfigurationError": "The connection string is malformed (check the password was pasted without extra characters).",
        }
        print(hints.get(name, ""), file=sys.stderr)
        sys.exit(1)
