terraform {
  required_version = ">= 1.9"

  required_providers {
    google = { source = "hashicorp/google", version = "~> 6.0" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }

  # State holds generated secrets, so it lives in a private, versioned bucket.
  # The bucket is passed at init time:  terraform init -backend-config="bucket=<state-bucket>"
  backend "gcs" {
    prefix = "leadbox"
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}
