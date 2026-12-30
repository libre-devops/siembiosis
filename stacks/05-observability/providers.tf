# Signs in from the environment: your Azure CLI session on your own machine, or ARM_CLIENT_ID,
# ARM_TENANT_ID, ARM_SUBSCRIPTION_ID and ARM_USE_OIDC in a pipeline.
provider "azurerm" {
  features {}

  # azurerm 5 registers no resource providers by default, so name the one this stack needs: Azure
  # Monitor, for the action group and the alert rules.
  resource_providers_to_register = ["Microsoft.Insights"]
}

# The action group module makes the group through azapi.
provider "azapi" {}

# Reads the day Splunk's certificate expires out of the certificate. It makes nothing.
provider "tls" {}
