# LeadBox backend (FastAPI + PostgreSQL)

Replacement for the Streamlit + MongoDB app. The old app and its MongoDB stay untouched until reconciliation passes.

## Run tests
```
python -m venv .venv && .venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest -q
```

## Environment (never commit; use Secret Manager on Cloud Run)
`LEADBOX_DATABASE_URL`, `LEADBOX_PASSWORD_PEPPER`, `LEADBOX_JWT_SECRET` (32+ bytes),
`LEADBOX_TOTP_ENCRYPTION_KEY` (Fernet key), `LEADBOX_MONGO_RO_URI` (read-only, migration only).

## Data mapping (MongoDB -> PostgreSQL)
| MongoDB | PostgreSQL |
|---|---|
| `leads` | `leads` (ID, dates, contact, status, money as NUMERIC, archive flag; unmapped fields in `extra` JSONB) |
| `leads.notes[]` | `lead_comments` + `lead_comment_edits` (full edit history) |
| `leads.allocationHistory[]` | `lead_allocations` (order kept in `seq`) |
| `leads.policyCopy` (base64) | `policy_documents` row + file in private bucket, SHA-256 verified |
| `lead-archive` | `archive_snapshots` (verbatim JSONB copy) |
| `leadbox-users` | `users` (email-based; passwords NOT migrated, users are invited to set new ones) |

## Migration runbook (read-only on the source)
1. `python -m migration.cli export --out export/2026-12-01` (needs `LEADBOX_MONGO_RO_URI`; writes an immutable export + checksums)
2. `python -m migration.cli load --src export/2026-12-01 --blobs blobs --email-map users.json`
3. `python -m migration.cli reconcile --src export/2026-12-01 --blobs blobs` (exit code 1 on any difference)
