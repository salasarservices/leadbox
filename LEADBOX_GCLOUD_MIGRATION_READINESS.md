# LeadBox Google Cloud Migration Readiness

This document is the working handoff for human developers and AI agents involved in migrating LeadBox from Streamlit/MongoDB to Google Cloud.

## Non-negotiable data-safety rule

The existing Streamlit application and its live data must remain untouched.

- Do not modify Streamlit source code, configuration, secrets, or deployment settings.
- Do not update, delete, rename, reformat, or re-index the source MongoDB data as part of migration.
- Use a dedicated read-only MongoDB identity for discovery and extraction.
- Write migrated data only to the new Google Cloud target environment.
- Preserve a complete immutable source export and retain the original MongoDB source for rollback and verification.

The existing Streamlit application remains the source of truth until the new application has passed reconciliation and user acceptance testing.

## Current application locations

- LeadBox: `E:\LeadBox`
- Implemented Nexus application: `C:\Users\salas\nexus`

The `E:\NEXUS` directory was identified as a specification/documentation copy. The implemented Nexus codebase is the `C:\Users\salas\nexus` directory.

## What the current code reveals

### LeadBox

LeadBox is a Streamlit/Python application using:

- Streamlit
- PyMongo/MongoDB
- Pandas
- Plotly
- PDF rendering and PDF generation libraries

The application reads its MongoDB connection from the Streamlit secret named `mongo_uri_leads`. The source code reveals the secret key name, database name, collection names, and expected data access pattern, but it does not reveal the actual connection string or password.

Current database details inferred from code:

- Database: `sal-leads`
- Collections: `leads`, `leadbox-users`, `lead-archive`
- Connection secret key: `mongo_uri_leads`

The actual MongoDB host, username, password, replica-set configuration, network access, and backup status must be provided through a secure channel or obtained from the existing deployment environment. They must not be committed to this repository or pasted into chat.

### Nexus

Nexus provides the preferred target platform pattern:

- React/TypeScript frontend
- FastAPI backend
- SQLAlchemy and Alembic
- PostgreSQL
- JWT authentication with refresh-token rotation
- Server-side RBAC and organizational scoping
- Google Cloud Storage document handling
- Cloud Run deployment
- Artifact Registry
- Secret Manager integration
- GitHub Actions deployment using Workload Identity Federation
- Structured logging and Sentry monitoring

Nexus configuration reveals expected variables such as `DATABASE_URL`, `JWT_SECRET`, and GCS settings, but not their secret values. The actual Nexus production database must be verified because some implementation references indicate Neon while the deployment documentation discusses Cloud SQL.

## Recommended target architecture

The recommended target is a LeadBox module within the Nexus platform, using separate LeadBox tables or a dedicated schema while reusing Nexus authentication, users, RBAC, deployment, storage, and monitoring.

### Target services

- React/TypeScript LeadBox interface
- FastAPI LeadBox API module
- PostgreSQL on Cloud SQL
- Private Google Cloud Storage bucket for policy copies
- Cloud Run service
- Secret Manager
- Artifact Registry
- Cloud Run migration job for database migrations
- GitHub Actions with Workload Identity Federation
- Cloud Logging, Cloud Monitoring, and Sentry

MongoDB should remain unchanged and available as the rollback source during the migration period.

## Information required before implementation

### Source-data access

- Read-only MongoDB connection arrangement
- Confirmation that MongoDB is the authoritative live source
- Database and collection confirmation
- Approximate record and document counts
- Source backup/export policy
- Decision on repeated snapshots versus external MongoDB change-stream capture for live changes

### Nexus access

- Confirmation that `C:\Users\salas\nexus` is the correct implementation repository
- Separate development branch or working copy
- Current production deployment details
- Verification of Neon versus Cloud SQL usage
- Existing authentication and organizational hierarchy requirements

### Google Cloud

- GCP project ID
- Billing account
- Primary region
- Development, staging, and production environment strategy
- Cloud SQL instance decision
- Cloud Storage bucket decision
- Artifact Registry repository
- Cloud Run service accounts
- Secret Manager access
- DNS/domain requirements
- Production approval process

### Business rules

- LeadBox-to-Nexus role mapping
- Branch, vertical, and assignment visibility rules
- Status-transition rules
- Date and timezone rules
- Export requirements
- Policy-copy file types and size limits
- Comment and history editability rules
- Archive and restore rules
- Email or notification requirements
- Whether the first production release must be read-only

## Migration acceptance criteria

Migration is not considered successful until the following are reconciled:

- Every source lead exists in the target
- Existing LeadBox identifiers are preserved
- Dates and timestamps match exactly
- Statuses and archive state match exactly
- Assignments and user mappings match exactly
- Comments and comment history match exactly
- Policy-copy files match by checksum
- Source and target counts reconcile
- Sample records have been validated by business users
- The original MongoDB source remains unchanged and usable for rollback

## Initial GCP project guidance

Yes, creating a dedicated GCP project is the correct first step. Create the project before provisioning Cloud Run, Cloud SQL, Storage, Artifact Registry, or Secret Manager resources.

### Current GCP checkpoint

- GCP project created: `leadbox-508211`
- Billing status: enabled
- Current working assumption: use this project for development only
- No production database, production storage, or live-data migration has been created
- No LeadBox application or source MongoDB data has been modified

Recommended project separation:

- `leadbox-dev`
- `leadbox-staging`
- `leadbox-prod`

If the organization already has an approved Nexus GCP project structure, LeadBox may use the existing project boundaries, but production resources and secrets must remain clearly separated from development resources.

Creating the project does not require modifying LeadBox or Nexus. Do not create production databases or copy live data until the migration design and access controls are approved.

## Immediate next steps

1. Create or obtain the approved GCP project structure.
2. Enable billing and required APIs only in the development project initially.
3. Establish read-only MongoDB access.
4. Verify the Nexus production database and deployment configuration.
5. Produce a read-only LeadBox data inventory and reconciliation plan.
6. Approve the target schema, role mapping, and cutover strategy.

No application code should be changed until these prerequisites and the data-preservation approach are approved.

## Next-session resume point

Resume with the following sequence:

1. Confirm the intended GCP region; Nexus currently uses `asia-southeast1`.
2. Enable the development APIs: Cloud Run, Artifact Registry, Cloud SQL Admin, Cloud Storage, Secret Manager, IAM Credentials, and Service Usage.
3. Establish a temporary, read-only MongoDB access path for `sal-leads`.
4. Inventory the source collections, records, dates, comments, archives, and policy-copy files without changing the Streamlit application or MongoDB source.

Do not create production resources or import live LeadBox data until the target architecture, migration controls, and reconciliation criteria have been approved.
