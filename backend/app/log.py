"""Structured audit logging. Cloud Run turns one-line JSON on stdout into searchable log entries,
which the failed-sign-in alert and Cloud Logging queries rely on. Never log passwords, tokens or comment text."""
import json
import sys
from datetime import UTC, datetime


def audit_event(event: str, actor: str | None, ip: str | None, **detail) -> None:
    record = {
        "severity": "WARNING" if event.endswith(("failed", "blocked_locked", "reuse_detected")) else "INFO",
        "message": event,
        "event": event,
        "actor": actor,
        "ip": ip,
        "time": datetime.now(UTC).isoformat(),
        **{k: v for k, v in detail.items() if k not in {"body", "edits", "password", "token"}},
    }
    sys.stdout.write(json.dumps(record, default=str) + "\n")
    sys.stdout.flush()
