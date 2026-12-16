# LeadBox → Nexus migration field mapping (draft)

This is a planning artifact based on static source-code inspection only. It does
not contain credentials and does not authorize a database read or a write to
LeadBox, MongoDB, Nexus, or Google Cloud.

## Verified source and target shape

LeadBox source:

- MongoDB database: `sal-leads`
- Collections: `leads`, `leadbox-users`, `lead-archive`
- Lead document source fields are defined/used in `main.py`.
- The MongoDB connection is read from the Streamlit secret key
  `mongo_uri_leads`.

Nexus target:

- PostgreSQL `leads` table with required `lead_code`, `client_name`,
  `vertical_id`, `branch_id`, and `created_by`.
- User references are UUID foreign keys (`rm_id`, `cse_id`, `vh_id`, `bh_id`).
- Stage changes use `lead_stage_history`.
- File metadata uses `lead_documents`; files are intended for GCS in production.
- Field-level changes use `lead_audit_log`.

## Proposed mapping

| LeadBox source | Nexus target | Status / treatment |
|---|---|---|
| `_id` | `extended_data.source_mongo_id` or a dedicated legacy-ID column | Preserve exactly as a string; do not replace it with the Nexus UUID only. Final storage decision required. |
| `leadId` | `lead_code` plus legacy-ID preservation | Do not regenerate or discard the existing LeadBox identifier during import. Nexus’s normal `NX-*` generator must not be used for migrated records unless a separate target field is agreed. |
| `leadDate` | `extended_data.source_lead_date` and/or a new canonical date field | Nexus `leads` currently has no direct LeadBox-equivalent lead-date column. Add a migration or define an explicit canonical mapping before import. |
| `companyName` | `client_name` | Direct mapping. Confirm null/blank policy. |
| `contactName` | `contact_person` | Direct mapping. |
| `contactPhone` | `contact_phone` | Direct mapping. |
| `contactEmail` | `contact_email` | Direct mapping. |
| `productType` | `vertical_id` and/or `extended_data.product_type` | Requires business mapping. Product labels cannot be assumed to equal Nexus verticals. |
| `leadStatus` | `current_stage` and possibly `terminal_outcome` | Requires an approved status translation table. A simple one-to-one mapping is not safe. |
| `brokerageReceived` | `brokerage_achieved` | Numeric conversion and null handling required. |
| `netPremium` | `brokerage_premium` or `expected_premium` only if business-approved | These fields are not semantically identical. Do not map automatically without confirmation. |
| `allocatedTo.displayName` | One of the role-specific user UUID fields | Resolve by normalized identity against `leadbox-users` and Nexus `users`; preserve unresolved display name in `extended_data`. |
| `allocatedTo.userId/email` | Role-specific user identity | LeadBox currently creates these as null, so name reconciliation is required. |
| `notes[]` | `lead.notes` plus preserved history structure | Nexus currently has a single text field, while LeadBox has multiple timestamped notes and edit history. A dedicated comments table or JSONB extension is needed to preserve all entries. |
| `allocationHistory[]` | `lead_stage_history` is not equivalent | Allocation changes need a dedicated assignment-history model/table or a clearly defined audit-log representation. |
| `policyCopy` | `lead_documents` with `doc_type=policy_copy` | Decode source data, calculate checksum, upload only to the approved target bucket, and preserve original filename, MIME type, uploader, and timestamp. |
| `createdAt` / `updatedAt` | `created_at` / `updated_at` | Preserve source UTC instants exactly; do not substitute import time. |
| `isArchived`, `archivedAt`, `archivedBy` | `deleted_at` plus audit metadata, or a dedicated archive state | Requires an approved archive/restore semantic mapping. The source `lead-archive` collection must also be reconciled. |
| `legacyNumber`, `schemaVersion`, `emailRecipients`, `messageText` | `extended_data` | Preserve losslessly unless an explicit target field is added. |

## Why the existing Nexus import endpoint is insufficient

The current `/import/leads/preview` and `/import/leads/confirm` workflow is
designed for Excel rows, not a lossless MongoDB migration. It currently:

- requires a branch and a selected vertical;
- generates a new Nexus lead code;
- sets creation and stage timestamps to import time;
- supports only a small subset of lead fields;
- has no support for comments, comment edit history, allocation history,
  archived records, policy-copy bytes, or source identifiers.

It must not be used for the production migration without an explicit extension
and a dry-run reconciliation path.

## Required decisions before importer implementation

1. Approved LeadBox-status → Nexus-stage/outcome mapping.
2. Source-to-Nexus vertical mapping for every distinct `productType`.
3. Source-to-Nexus branch mapping; LeadBox does not expose a required Nexus
   `branch_id` in the verified lead document shape.
4. User identity matching and unresolved-user policy.
5. Canonical storage for LeadBox lead date and legacy identifiers.
6. Dedicated target model for comments and allocation history.
7. Archive/restore semantics.
8. Approved GCS bucket, object-key convention, and checksum verification plan.
9. Whether the first production release is read-only.

## Safe execution sequence

1. Obtain a temporary read-only MongoDB identity for `sal-leads`.
2. Run a metadata-only inventory: counts, field presence, distinct values,
   date ranges, archive counts, and policy-copy metadata.
3. Export immutable source data and calculate checksums without modifying the
   source application or collections.
4. Resolve the decisions above and implement a dry-run importer that writes
   only to a development target.
5. Reconcile counts, identifiers, timestamps, statuses, assignments, notes,
   allocation history, archives, and policy-file checksums.
6. Obtain business-user acceptance before any production cutover.
