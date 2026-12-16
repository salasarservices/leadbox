resource "google_artifact_registry_repository" "images" {
  repository_id = local.name
  location      = var.region
  format        = "DOCKER"
  docker_config {
    immutable_tags = true # a pushed tag can never be overwritten, so a deployed image is always traceable
  }
  depends_on = [google_project_service.api]
}

locals {
  secret_env = {
    LEADBOX_DATABASE_URL        = "database-url"
    LEADBOX_JWT_SECRET          = "jwt-secret"
    LEADBOX_PASSWORD_PEPPER     = "password-pepper"
    LEADBOX_TOTP_ENCRYPTION_KEY = "totp-key"
  }
}

resource "google_cloud_run_v2_service" "api" {
  name                = "${local.name}-api"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL" # staff reach it from anywhere; the app enforces sign-in
  deletion_protection = var.deletion_protection

  template {
    service_account                  = google_service_account.run.email
    max_instance_request_concurrency = 40
    timeout                          = "30s"

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = google_compute_network.vpc.id
        subnetwork = google_compute_subnetwork.run.id
      }
    }

    containers {
      image = var.image

      resources {
        limits   = { cpu = "1", memory = "512Mi" }
        cpu_idle = true
      }

      env {
        name  = "LEADBOX_COOKIE_SECURE"
        value = "true"
      }
      env {
        name  = "LEADBOX_STORAGE_BACKEND"
        value = "gcs"
      }
      env {
        name  = "LEADBOX_POLICY_BUCKET"
        value = google_storage_bucket.policy.name
      }
      env {
        name  = "LEADBOX_ALLOWED_EMAIL_DOMAIN"
        value = var.allowed_email_domain
      }
      dynamic "env" {
        for_each = local.secret_env
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.s[env.value].secret_id
              version = "latest"
            }
          }
        }
      }

      startup_probe {
        http_get {
          path = "/healthz"
        }
        period_seconds    = 3
        failure_threshold = 10
      }
      liveness_probe {
        http_get {
          path = "/healthz"
        }
        period_seconds = 30
      }
    }
  }

  lifecycle {
    # The deploy workflow owns the image; Terraform must not roll it back.
    ignore_changes = [template[0].containers[0].image, client, client_version]
  }

  depends_on = [google_secret_manager_secret_version.s, google_secret_manager_secret_iam_member.run_reads]
}

# The service is reachable by anyone on the internet; every endpoint except /healthz requires a signed-in user.
resource "google_cloud_run_v2_service_iam_member" "public" {
  name     = google_cloud_run_v2_service.api.name
  location = var.region
  role     = "roles/run.invoker"
  member   = "allUsers"
}

# One-off job that applies database migrations (alembic upgrade head) before each deployment.
resource "google_cloud_run_v2_job" "migrate" {
  name                = "${local.name}-migrate"
  location            = var.region
  deletion_protection = var.deletion_protection

  template {
    template {
      service_account = google_service_account.run.email
      max_retries     = 0
      timeout         = "600s"

      vpc_access {
        egress = "PRIVATE_RANGES_ONLY"
        network_interfaces {
          network    = google_compute_network.vpc.id
          subnetwork = google_compute_subnetwork.run.id
        }
      }

      containers {
        image   = var.image
        command = ["alembic"]
        args    = ["upgrade", "head"]
        env {
          name = "LEADBOX_DATABASE_URL"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.s["database-url"].secret_id
              version = "latest"
            }
          }
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [template[0].template[0].containers[0].image, client, client_version]
  }

  depends_on = [google_secret_manager_secret_version.s, google_secret_manager_secret_iam_member.run_reads]
}

# One-off job that creates the first administrator. The database has no public address, so this runs inside Google
# Cloud. The one-time link goes into the bootstrap-link secret (never into the job's logs). Run it once:
#   gcloud run jobs execute <name> --region <region> --wait --args=bootstrap-admin,--email,<you>,--base-url,<service url>,--to-secret,<secret id>
resource "google_cloud_run_v2_job" "bootstrap" {
  name                = "${local.name}-bootstrap"
  location            = var.region
  deletion_protection = var.deletion_protection

  template {
    template {
      service_account = google_service_account.run.email
      max_retries     = 0
      timeout         = "120s"

      vpc_access {
        egress = "PRIVATE_RANGES_ONLY"
        network_interfaces {
          network    = google_compute_network.vpc.id
          subnetwork = google_compute_subnetwork.run.id
        }
      }

      containers {
        image   = var.image
        command = ["python", "-m", "app.cli"]
        args    = ["--help"] # the real arguments are passed when the job is executed
        env {
          name  = "LEADBOX_ALLOWED_EMAIL_DOMAIN"
          value = var.allowed_email_domain
        }
        dynamic "env" {
          for_each = local.secret_env
          content {
            name = env.key
            value_source {
              secret_key_ref {
                secret  = google_secret_manager_secret.s[env.value].secret_id
                version = "latest"
              }
            }
          }
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [template[0].template[0].containers[0].image, client, client_version]
  }

  depends_on = [google_secret_manager_secret_version.s, google_secret_manager_secret_iam_member.run_reads]
}

# Holds the first administrator's one-time link. Starts empty; delete its version once the link has been used.
resource "google_secret_manager_secret" "bootstrap_link" {
  secret_id = "${local.name}-bootstrap-link"
  replication {
    auto {}
  }
  depends_on = [google_project_service.api]
}

# The app may add a version (write the link) but not read it back.
resource "google_secret_manager_secret_iam_member" "run_writes_bootstrap_link" {
  secret_id = google_secret_manager_secret.bootstrap_link.id
  role      = "roles/secretmanager.secretVersionAdder"
  member    = "serviceAccount:${google_service_account.run.email}"
}
