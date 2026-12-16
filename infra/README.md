# LeadBox infrastructure (Google Cloud, Terraform)

One Google Cloud project per environment (dev, staging, prod). Nothing here has been applied yet.

## What it creates
| Piece | Setting |
|---|---|
| Cloud Run service + migration job | scales to zero in dev, 1 warm instance in prod; non-root container; secrets from Secret Manager |
| Cloud SQL PostgreSQL 16 | private IP only, TLS required, daily backups (14 kept), point-in-time recovery, HA in prod |
| Cloud Storage bucket | private, public access blocked, versioned, 7-day soft delete (policy copies) |
| Secret Manager | database URL, JWT key, password pepper, TOTP key (generated; never printed) |
| Artifact Registry | immutable image tags |
| IAM | separate runtime and deploy service accounts, least privilege; GitHub deploys with Workload Identity Federation (no keys), limited to this repository |
| Monitoring | uptime check, 5xx alert, failed-sign-in alert, e-mail notifications |

## First-time set-up (dev)
1. Create a private, versioned state bucket (once per environment):
   `gcloud storage buckets create gs://<project>-tfstate --location=<region> --uniform-bucket-level-access --public-access-prevention`
   `gcloud storage buckets update gs://<project>-tfstate --versioning`
2. `cd infra/terraform`
3. `terraform init -backend-config="bucket=<project>-tfstate"`
4. `terraform apply -var-file=envs/dev.tfvars -var alert_email=<mailbox>`
5. Copy the outputs into GitHub repository variables: `GCP_PROJECT_ID`, `GCP_REGION`, `GCP_IMAGE_REPOSITORY`,
   `CLOUD_RUN_SERVICE`, `CLOUD_RUN_MIGRATE_JOB`, `GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_DEPLOY_SERVICE_ACCOUNT`.
   The deploy workflow stays switched off until `GCP_PROJECT_ID` exists.

## First administrator
Run once, from a trusted machine (for example through the Cloud SQL Auth Proxy), never as a Cloud Run job, because a job's
output is kept in Cloud Logging and the command prints a one-time link:

    $env:LEADBOX_DATABASE_URL = "<database url via the proxy>"   # plus the pepper, JWT and TOTP keys from Secret Manager
    python -m app.cli bootstrap-admin --email aritra@salasarservices.com --name "Aritra"

Open the link, choose a password, then set up the authenticator app. The command refuses to run if an administrator already
exists. More people are added from the Users screen; until an invite e-mail sender is set up, the administrator shares each
link by hand.

## Rules
- **The Terraform state contains generated secrets.** Keep the state bucket private; only the platform owner may read it.
- **Never change the password pepper** once users exist. It is protected with `prevent_destroy`.
- Production uses its own project, state bucket and `envs/prod.tfvars`, and deploys only through the approval-gated workflow.
- **Rollback:** the deploy workflow reverts traffic to the previous revision if the health check fails; to roll back by hand use
  `gcloud run services update-traffic <service> --to-revisions <revision>=100`.
- **Restore the database:** use Cloud SQL point-in-time recovery to a new instance, check it, then switch the database URL secret.
  Practise this once in dev before go-live.

## Not yet in place
- Cloud Armor / load balancer in front of Cloud Run (the app limits login attempts itself).
- Staging environment variables file, budget alerts, and customer-managed encryption keys.
- Not yet validated with `terraform validate` (the tool is not installed on the build machine; the CI job runs it).
