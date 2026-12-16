output "service_url" {
  value = google_cloud_run_v2_service.api.uri
}

output "service_name" {
  value = google_cloud_run_v2_service.api.name
}

output "migrate_job_name" {
  value = google_cloud_run_v2_job.migrate.name
}

output "image_repository" {
  value = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.images.repository_id}"
}

output "policy_bucket" {
  value = google_storage_bucket.policy.name
}

# Values to store as GitHub repository variables for the deploy workflow.
output "github_workload_identity_provider" {
  value = google_iam_workload_identity_pool_provider.github.name
}

output "github_deploy_service_account" {
  value = google_service_account.deploy.email
}

output "bootstrap_job" {
  value = google_cloud_run_v2_job.bootstrap.name
}

output "bootstrap_link_secret" {
  value = google_secret_manager_secret.bootstrap_link.secret_id
}
