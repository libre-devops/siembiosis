# The Microsoft Sentinel workspace 01-platform created, found by name. Only the Sentinel tables need it.
data "azurerm_log_analytics_workspace" "sentinel" {
  count = length(var.sentinel_tables) > 0 ? 1 : 0

  name                = local.workspace_name
  resource_group_name = local.platform_rg_name

  lifecycle {
    postcondition {
      condition     = self.location == var.location
      error_message = "The workspace is in ${self.location} and this stack in ${var.location}. Azure exports a workspace's tables only to a hub in the same region."
    }
  }
}
