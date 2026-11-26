# Organization-wide Cloud Audit Logs sink -> locked GCS bucket.
# NOT applied by the author: run `terraform validate/plan` first. Needs roles/logging.configWriter at org level.
terraform {
  required_providers { google = { source = "hashicorp/google", version = "~> 5.0" } }
}
variable "org_id"         { type = string }
variable "project_id"     { type = string }
variable "bucket_name"    { type = string }
variable "retention_days" { type = number default = 2555 }
provider "google" { project = var.project_id }

resource "google_storage_bucket" "audit" {
  name                        = var.bucket_name
  location                    = "US"
  uniform_bucket_level_access = true
  versioning { enabled = true }
  retention_policy {
    retention_period = var.retention_days * 86400
    is_locked        = false # set true ONLY when sure: a locked policy is irreversible
  }
}
resource "google_logging_organization_sink" "audit" {
  name             = "ship-to-lake"
  org_id           = var.org_id
  destination      = "storage.googleapis.com/${google_storage_bucket.audit.name}"
  include_children = true
  filter           = "logName:\"cloudaudit.googleapis.com\""
}
resource "google_storage_bucket_iam_member" "sink_writer" {
  bucket = google_storage_bucket.audit.name
  role   = "roles/storage.objectCreator"
  member = google_logging_organization_sink.audit.writer_identity
}
