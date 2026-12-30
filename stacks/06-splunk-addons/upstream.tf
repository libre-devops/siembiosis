data "azurerm_client_config" "current" {}

# What 02-splunk and 03-to-splunk created, found by name. Nothing is read from those stacks' state, and
# nothing is looked for when there is no test server.

data "azurerm_resource_group" "test_server" {
  count = var.test_server_enabled ? 1 : 0

  name = local.test_server_rg_name
}

data "azurerm_virtual_machine" "test_server" {
  count = var.test_server_enabled ? 1 : 0

  name                = local.test_server_vm_name
  resource_group_name = local.test_server_rg_name

  lifecycle {
    postcondition {
      condition     = self.location == var.location
      error_message = "The server is in ${self.location} and this stack in ${var.location}. Keep them the same: a Bastion goes in the region of the network it reaches into."
    }
  }
}

# A server that 02-splunk builds again keeps its name and its resource id, and has a new SSH host key.
# The id Azure gives each build is what tells them apart.
data "azapi_resource" "test_server" {
  count = var.test_server_enabled ? 1 : 0

  type                   = "Microsoft.Compute/virtualMachines@2024-11-01"
  resource_id            = data.azurerm_virtual_machine.test_server[0].id
  response_export_values = { build = "properties.vmId" }
}

# The subnet 02-splunk keeps for a Bastion, which is empty until this stack is applied.
data "azurerm_subnet" "bastion" {
  count = var.test_server_enabled ? 1 : 0

  name                 = "AzureBastionSubnet"
  virtual_network_name = local.test_server_vnet_name
  resource_group_name  = local.test_server_rg_name
}

# The app registration Splunk signs in as. The server holds its certificate, which
# `ldo-siem certificate rotate` gave to Microsoft.
data "azuread_application" "splunk" {
  count = var.test_server_enabled ? 1 : 0

  display_name = local.app_name
}
