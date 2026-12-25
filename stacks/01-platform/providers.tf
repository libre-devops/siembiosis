# Signs in from the environment: your Azure CLI session on your own machine, or ARM_CLIENT_ID,
# ARM_TENANT_ID, ARM_SUBSCRIPTION_ID and ARM_USE_OIDC in a pipeline.
provider "azurerm" {
  features {
    # Content Hub items and solutions a person installs from the portal are not in this state, so
    # without this the resource group delete fails the contains-resources check.
    resource_group {
      prevent_deletion_if_contains_resources = false
    }

    # A Log Analytics workspace is only soft-deleted by default, and an apply under the same name
    # within 14 days recovers it, custom table included, which the data collection rule refuses
    # (InvalidOutputTable). Purging on destroy gives every apply a new workspace.
    log_analytics_workspace {
      permanently_delete_on_destroy = true
    }
  }

  # azurerm 5 registers no resource providers by default, so name the ones this stack needs.
  resource_providers_to_register = [
    "Microsoft.Insights",
    "Microsoft.OperationalInsights",
    "Microsoft.OperationsManagement",
    "Microsoft.SecurityInsights",
  ]
}

provider "azapi" {}
