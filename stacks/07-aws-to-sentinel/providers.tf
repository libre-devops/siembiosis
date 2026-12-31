# Signs in to Azure from the environment: your Azure CLI session on your own machine, or ARM_CLIENT_ID,
# ARM_TENANT_ID, ARM_SUBSCRIPTION_ID and ARM_USE_OIDC in a pipeline.
provider "azurerm" {
  features {}

  # azurerm 5 registers no resource providers by default, so name the one this stack needs: managed
  # identities. 01-platform registers the rest.
  resource_providers_to_register = ["Microsoft.ManagedIdentity"]
}

# The managed identity module sets what the identity may be assigned to through azapi.
provider "azapi" {}

# Signs in to AWS from the environment as well: `aws login` or AWS_PROFILE on your own machine, or a
# role assumed with OpenID Connect in a pipeline. No key is kept here.
provider "aws" {
  region = var.aws_region
}

# Zips the function. It makes nothing in either cloud.
provider "archive" {}

# Waits for AWS to know a new role everywhere before Microsoft Sentinel is told of it.
provider "time" {}
