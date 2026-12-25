data "azurerm_client_config" "current" {}

# What 01-platform created, found by name. Nothing is read from that stack's state.

data "azurerm_resource_group" "platform" {
  name = local.platform_rg_name
}

data "azurerm_log_analytics_workspace" "sentinel" {
  name                = local.workspace_name
  resource_group_name = data.azurerm_resource_group.platform.name
}

data "azurerm_monitor_data_collection_endpoint" "alerts" {
  name                = local.dce_name
  resource_group_name = data.azurerm_resource_group.platform.name
}

data "azurerm_monitor_data_collection_rule" "alerts" {
  name                = local.dcr_name
  resource_group_name = data.azurerm_resource_group.platform.name

  # A property the rule does not know is dropped without a word, and one it misses is an empty column.
  lifecycle {
    postcondition {
      condition     = toset(flatten([for s in self.stream_declaration : s.column[*].name if s.stream_name == local.alert_stream])) == local.sent_properties
      error_message = "The data collection rule in Azure does not take what this Logic App sends. Apply 01-platform from the same version of the repository first."
    }
  }
}
