variable "project_id" {
  type        = string
  description = "Google Cloud project for this environment (use one project per environment)."
}

variable "env" {
  type        = string
  description = "dev, staging or prod."
  validation {
    condition     = contains(["dev", "staging", "prod"], var.env)
    error_message = "env must be dev, staging or prod."
  }
}

variable "region" {
  type        = string
  default     = "asia-south1" # Mumbai (confirmed 16 December 2026)
  description = "Primary region for all resources."
}

variable "github_repo" {
  type        = string
  default     = "salasarservices/leadbox"
  description = "GitHub repository allowed to deploy through Workload Identity Federation."
}

variable "alert_email" {
  type        = string
  default     = ""
  description = "Mailbox that receives alerts. Pass with -var; do not commit it. Empty = alerts are created but notify nobody."
}

variable "db_tier" {
  type    = string
  default = "db-f1-micro"
}

variable "min_instances" {
  type    = number
  default = 0
}

variable "max_instances" {
  type    = number
  default = 3
}

variable "deletion_protection" {
  type        = bool
  default     = true
  description = "Blocks accidental deletion of the database and service. Keep true outside throw-away environments."
}

variable "image" {
  type        = string
  default     = "us-docker.pkg.dev/cloudrun/container/hello"
  description = "Placeholder for the first apply. The deploy workflow replaces it; Terraform then ignores the image."
}

variable "allowed_email_domain" {
  type    = string
  default = "salasarservices.com"
}
