data "azurerm_client_config" "current" {}

# What 01-platform created, found by name. Nothing is read from that stack's state.

data "azurerm_resource_group" "platform" {
  name = local.platform_rg_name
}

data "azurerm_log_analytics_workspace" "sentinel" {
  name                = local.workspace_name
  resource_group_name = data.azurerm_resource_group.platform.name

  lifecycle {
    postcondition {
      condition     = self.location == var.location
      error_message = "The workspace is in ${self.location} and this stack in ${var.location}. Keep them the same: an alert rule goes in the region of the workspace it reads."
    }
  }
}

# The day the certificate expires is in the certificate, so nothing has to be looked up in Microsoft
# Entra ID and nobody has to type a date.
data "tls_certificate" "splunk" {
  count = var.splunk_certificate == null ? 0 : 1

  content = var.splunk_certificate
}

# The namespace 03-to-splunk made, when an alert about its hubs is on. A namespace that is not there
# stops the plan here, before anything is made.
data "azurerm_eventhub_namespace" "to_splunk" {
  count = local.hubs_watched ? 1 : 0

  name                = local.namespace_name
  resource_group_name = local.to_splunk_rg_name
}
