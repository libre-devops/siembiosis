# Signs in from the environment: your Azure CLI session on your own machine, or ARM_CLIENT_ID,
# ARM_TENANT_ID, ARM_SUBSCRIPTION_ID and ARM_USE_OIDC in a pipeline.
provider "azurerm" {
  features {
    # Defender for Servers adds resources of its own beside the VM, which are not in this state.
    resource_group {
      prevent_deletion_if_contains_resources = false
    }
  }

  # azurerm 5 registers no resource providers by default, so name the ones this stack needs.
  resource_providers_to_register = [
    "Microsoft.Compute",
    "Microsoft.KeyVault",
    "Microsoft.Network",
    "Microsoft.Security",
    "Microsoft.Storage",
  ]

  # The storage account takes no shared keys.
  storage_use_azuread = true
}

provider "azapi" {}
