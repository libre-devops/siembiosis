# Signs in from the environment: your Azure CLI session on your own machine, or ARM_CLIENT_ID,
# ARM_TENANT_ID, ARM_SUBSCRIPTION_ID and ARM_USE_OIDC in a pipeline. The app registration and its
# Microsoft Graph permission need a Microsoft Entra ID role that can consent for the whole tenant.
provider "azuread" {}

provider "azurerm" {
  features {}

  # azurerm 5 registers no resource providers by default, so name the ones this stack needs. Defender
  # asks for Microsoft.Insights before it streams.
  resource_providers_to_register = [
    "Microsoft.EventHub",
    "Microsoft.Insights",
    "Microsoft.Network",
    "Microsoft.Storage",
  ]

  # The storage account takes no shared keys.
  storage_use_azuread = true
}
