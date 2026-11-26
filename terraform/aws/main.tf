# Organization CloudTrail -> immutable S3 archive (Object Lock, versioned, encrypted).
# Run from the AWS Organizations MANAGEMENT account. NOT applied by the author: run `terraform validate/plan` first.
terraform {
  required_providers { aws = { source = "hashicorp/aws", version = "~> 5.0" } }
}
variable "bucket_name"    { type = string }
variable "retention_days" { type = number  default = 2555 } # ~7 years (SOX/bank norm)
variable "region"         { type = string  default = "us-east-1" }
provider "aws" { region = var.region }
data "aws_caller_identity" "me" {}

resource "aws_kms_key" "logs" {
  description         = "Audit log encryption"
  enable_key_rotation = true
}

resource "aws_s3_bucket" "audit" {
  bucket              = var.bucket_name
  object_lock_enabled = true
}
resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_object_lock_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule { default_retention { mode = "COMPLIANCE" days = var.retention_days } }
  depends_on = [aws_s3_bucket_versioning.audit]
}
resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule { apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" kms_master_key_id = aws_kms_key.logs.arn } }
}
resource "aws_s3_bucket_public_access_block" "audit" {
  bucket = aws_s3_bucket.audit.id
  block_public_acls = true  block_public_policy = true
  ignore_public_acls = true restrict_public_buckets = true
}
data "aws_iam_policy_document" "bucket" {
  statement {
    sid = "CloudTrailAclCheck" actions = ["s3:GetBucketAcl"] resources = [aws_s3_bucket.audit.arn]
    principals { type = "Service" identifiers = ["cloudtrail.amazonaws.com"] }
  }
  statement {
    sid = "CloudTrailWrite" actions = ["s3:PutObject"] resources = ["${aws_s3_bucket.audit.arn}/AWSLogs/*"]
    principals { type = "Service" identifiers = ["cloudtrail.amazonaws.com"] }
    condition { test = "StringEquals" variable = "s3:x-amz-acl" values = ["bucket-owner-full-control"] }
  }
}
resource "aws_s3_bucket_policy" "audit" {
  bucket = aws_s3_bucket.audit.id
  policy = data.aws_iam_policy_document.bucket.json
}
resource "aws_cloudtrail" "org" {
  name                          = "org-trail"
  s3_bucket_name                = aws_s3_bucket.audit.id
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.logs.arn
  depends_on                    = [aws_s3_bucket_policy.audit]
}
output "bucket" { value = aws_s3_bucket.audit.id }
