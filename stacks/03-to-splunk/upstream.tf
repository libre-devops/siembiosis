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

# The network 02-splunk built for its server, found by name. Only that server's private endpoint needs it.
data "azurerm_virtual_network" "test_server" {
  count = var.test_server_enabled ? 1 : 0

  name                = local.test_server_vnet_name
  resource_group_name = local.test_server_rg_name

  lifecycle {
    postcondition {
      condition     = self.location == var.location
      error_message = "The server's network is in ${self.location} and this stack in ${var.location}. Azure puts a private endpoint in the region of its network."
    }
  }
}

data "azurerm_subnet" "test_server" {
  count = var.test_server_enabled ? 1 : 0

  name                 = local.test_server_subnet_name
  virtual_network_name = data.azurerm_virtual_network.test_server[0].name
  resource_group_name  = local.test_server_rg_name
}
