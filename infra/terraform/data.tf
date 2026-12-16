# ---- PostgreSQL (Cloud SQL): private IP only, TLS required, daily backups + point-in-time recovery ----
resource "random_password" "db" {
  length  = 32
  special = false # keeps the connection URL free of characters that need escaping
}

resource "google_sql_database_instance" "pg" {
  name                = local.name
  database_version    = "POSTGRES_16"
  region              = var.region
  deletion_protection = var.deletion_protection

  settings {
    tier                        = var.db_tier
    edition                     = "ENTERPRISE"
    availability_type           = var.env == "prod" ? "REGIONAL" : "ZONAL"
    disk_type                   = "PD_SSD"
    disk_autoresize             = true
    deletion_protection_enabled = var.deletion_protection

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.vpc.id
      ssl_mode        = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      start_time                     = "20:00" # 01:30 IST
      transaction_log_retention_days = 7
      backup_retention_settings {
        retained_backups = 14
      }
    }

    maintenance_window {
      day  = 7 # Sunday
      hour = 21
    }

    insights_config {
      query_insights_enabled = true
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
  }

  depends_on = [google_service_networking_connection.private_services]
}

resource "google_sql_database" "app" {
  name     = "leadbox"
  instance = google_sql_database_instance.pg.name
}

resource "google_sql_user" "app" {
  name     = "leadbox_app"
  instance = google_sql_database_instance.pg.name
  password = random_password.db.result
}

# ---- Private bucket for policy copies ----
resource "google_storage_bucket" "policy" {
  name                        = "${var.project_id}-${local.name}-policy"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = true
  }
  soft_delete_policy {
    retention_duration_seconds = 604800 # 7 days
  }
  depends_on = [google_project_service.api]
}

# ---- Secrets (values are generated here and never printed; the state bucket must stay private) ----
resource "random_password" "jwt" {
  length  = 64
  special = false
}

resource "random_password" "pepper" {
  length  = 64
  special = false
  # Changing the pepper would invalidate every stored password, so it is protected.
  lifecycle {
    prevent_destroy = true
  }
}

resource "random_id" "totp_key" {
  byte_length = 32
}

locals {
  secret_names = ["database-url", "jwt-secret", "password-pepper", "totp-key"]
  secrets = {
    "database-url"    = "postgresql+psycopg://${google_sql_user.app.name}:${random_password.db.result}@${google_sql_database_instance.pg.private_ip_address}/${google_sql_database.app.name}?sslmode=require"
    "jwt-secret"      = random_password.jwt.result
    "password-pepper" = random_password.pepper.result
    "totp-key"        = "${random_id.totp_key.b64_url}=" # Fernet needs url-safe base64 with padding
  }
}

resource "google_secret_manager_secret" "s" {
  for_each  = toset(local.secret_names)
  secret_id = "${local.name}-${each.value}"
  replication {
    auto {}
  }
  depends_on = [google_project_service.api]
}

resource "google_secret_manager_secret_version" "s" {
  for_each    = toset(local.secret_names)
  secret      = google_secret_manager_secret.s[each.value].id
  secret_data = local.secrets[each.value]
}
