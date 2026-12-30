# Signs in from the environment: your Azure CLI session on your own machine, or ARM_CLIENT_ID,
# ARM_TENANT_ID, ARM_SUBSCRIPTION_ID and ARM_USE_OIDC in a pipeline.
provider "azurerm" {
  features {}

  # azurerm 5 registers no resource providers by default, so name the ones this stack needs.
  # 01-platform registers the rest.
  resource_providers_to_register = ["Microsoft.Logic"]
}

provider "azapi" {}

# Used only to find the app registration 03-to-splunk made, when Vector is to sign in as it. A person
# signed in to the tenant can read it. A pipeline's identity needs Application.Read.All.
provider "azuread" {}
