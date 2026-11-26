# Subscription Activity Log -> locked storage account. Repeat per subscription (or loop with for_each).
# NOT applied by the author: run `terraform validate/plan` first.
terraform {
  required_providers { azurerm = { source = "hashicorp/azurerm", version = "~> 3.100" } }
}
provider "azurerm" { features {} }
variable "subscription_id" { type = string }
variable "location"        { type = string  default = "eastus" }
variable "storage_name"    { type = string }
data "azurerm_subscription" "this" { subscription_id = var.subscription_id }

resource "azurerm_resource_group" "audit" { name = "rg-audit-lake" location = var.location }
resource "azurerm_storage_account" "audit" {
  name                     = var.storage_name
  resource_group_name      = azurerm_resource_group.audit.name
  location                 = var.location
  account_tier             = "Standard"
  account_replication_type = "GRS"
  min_tls_version          = "TLS1_2"
  blob_properties { versioning_enabled = true }
}
resource "azurerm_storage_container" "logs" {
  name                 = "activity-logs"
  storage_account_name = azurerm_storage_account.audit.name
}
resource "azurerm_storage_management_policy" "retain" {
  storage_account_id = azurerm_storage_account.audit.id
  rule {
    name = "retain-7y" enabled = true
    filters { blob_types = ["blockBlob"] }
    actions { base_blob { tier_to_cool_after_days_since_modification_greater_than = 90 } }
  }
}
resource "azurerm_monitor_diagnostic_setting" "activity" {
  name               = "ship-to-lake"
  target_resource_id = data.azurerm_subscription.this.id
  storage_account_id = azurerm_storage_account.audit.id
  enabled_log { category = "Administrative" }
  enabled_log { category = "Security" }
  enabled_log { category = "Policy" }
  enabled_log { category = "Alert" }
}
# Protect the evidence: a delete lock means removing the diagnostic target is a loud, separate act.
resource "azurerm_management_lock" "audit" {
  name       = "no-delete-audit"
  scope      = azurerm_storage_account.audit.id
  lock_level = "CanNotDelete"
}
