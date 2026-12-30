# Signs in from the environment: your Azure CLI session on your own machine, or ARM_CLIENT_ID,
# ARM_TENANT_ID, ARM_SUBSCRIPTION_ID and ARM_USE_OIDC in a pipeline. The stack only reads through
# these three: the Bastion is made and removed by the session's own scripts, with the Azure CLI.
provider "azurerm" {
  features {}

  # azurerm 5 registers no resource providers by default, and this stack makes nothing that needs one.
  resource_providers_to_register = []
}

# Reads the one thing about the server that changes when it is rebuilt.
provider "azapi" {}

# Finds the app registration 03-to-splunk made, for its client id.
provider "azuread" {}

# Runs the role. The role module writes its playbook and variables with the local provider.
provider "ansible" {}

provider "local" {}
