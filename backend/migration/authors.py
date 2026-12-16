"""Carry each legacy user's history over to their new account.

The old app stamped every comment, comment edit, allocation change, policy upload and archive with the
sign-in username (lower case, e.g. "anurupa"). The user map links that username to the person's
@salasarservices.com address. Here every one of those stamps is rewritten to the address, so the new app
shows the work under the right person. Nothing is dropped: the original username is kept on the lead
(`extra.legacy_authors`), the user row keeps `legacy_username`, and archive snapshots stay byte-for-byte raw.
"""
from __future__ import annotations

from collections import Counter

from .transform import LeadBundle, _official

KINDS = ("comments", "comment_edits", "allocation_changes", "policy_uploads", "archived_leads")


def norm(stamp: str) -> str:
    """'@Sal.Anurupa ' and 'sal.anurupa' are the same person."""
    return stamp.strip().lstrip("@").strip().lower()


class AuthorMap:
    def __init__(self, user_map: dict[str, str | dict]):
        self.alias: dict[str, str] = {}
        for key, value in user_map.items():
            entry = {"email": value} if isinstance(value, str) else dict(value)
            email = _official(entry.get("email"))
            if email:
                for name in [key, *entry.get("aliases", [])]:
                    self.alias[norm(str(name))] = email
        self.seen: Counter[tuple[str, str | None]] = Counter()   # (stamp as found, address or None)

    def map(self, stamp: str | None) -> str | None:
        if stamp is None:
            return None
        email = self.alias.get(norm(stamp))
        self.seen[(stamp.strip(), email)] += 1
        return email or stamp

    def apply(self, b: LeadBundle) -> LeadBundle:
        """Rewrite every author stamp on one lead. Returns the same bundle, changed in place."""
        originals: dict[str, str] = {}

        def m(stamp: str | None) -> str | None:
            out = self.map(stamp)
            if stamp and out != stamp:
                originals[stamp.strip()] = out
            return out

        for c in b.comments:
            c["created_by"] = m(c["created_by"])
            for e in c["edits"]:
                e["edited_by"] = m(e["edited_by"])
        for a in b.allocations:
            a["edited_by"] = m(a["edited_by"])
        if b.policy:
            b.policy.uploaded_by = m(b.policy.uploaded_by)
        b.lead["archived_by"] = m(b.lead["archived_by"])
        if originals:
            b.lead["extra"] = {**b.lead["extra"], "legacy_authors": originals}
        return b

    def apply_archive(self, row: dict) -> dict:
        row["archived_by"] = self.map(row["archived_by"])    # the raw snapshot keeps the original stamp
        return row

    def report(self) -> list[str]:
        """One line per distinct stamp found: how often, and whose account it now belongs to."""
        rows = sorted(self.seen.items(), key=lambda kv: (kv[0][1] is not None, -kv[1]))
        return [f"  {stamp!r:<28} x{n:<5} -> {email or 'NOT MAPPED (kept as written)'}" for (stamp, email), n in rows]


def count_by_author(bundles_and_archive) -> dict[str, Counter]:
    """Expected per-person totals from already-mapped records, for reconciliation."""
    out: dict[str, Counter] = {}
    bundles, archive_rows = bundles_and_archive

    def add(who: str | None, kind: str):
        if who and "@" in who:
            out.setdefault(who, Counter())[kind] += 1

    for b in bundles:
        for c in b.comments:
            add(c["created_by"], "comments")
            for e in c["edits"]:
                add(e["edited_by"], "comment_edits")
        for a in b.allocations:
            add(a["edited_by"], "allocation_changes")
        if b.policy:
            add(b.policy.uploaded_by, "policy_uploads")
        add(b.lead["archived_by"], "archived_leads")
    for r in archive_rows:
        add(r["archived_by"], "archive_snapshots")
    return out
