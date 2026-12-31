data "azurerm_client_config" "current" {}

# What 01-platform created, found by name. Nothing is read from that stack's state.

data "azurerm_resource_group" "platform" {
  name = local.platform_rg_name
}

data "azurerm_log_analytics_workspace" "sentinel" {
  name                = local.workspace_name
  resource_group_name = data.azurerm_resource_group.platform.name
}

data "azurerm_monitor_data_collection_endpoint" "platform" {
  name                = local.dce_name
  resource_group_name = data.azurerm_resource_group.platform.name
}

# The AWS account the run is signed in to.

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

# Whether the account gives out web identity tokens, and under which issuer. It is one setting for the
# whole account, so this stack reads it and never changes it.
data "aws_iam_outbound_web_identity_federation" "account" {
  count = local.push ? 1 : 0

  lifecycle {
    postcondition {
      condition     = startswith(coalesce(self.issuer_identifier, "none"), "https://")
      error_message = "This AWS account does not give out web identity tokens, which is how the function signs in to Microsoft with no secret. Switch it on for the account first: outbound_web_identity_federation = true in libre-devops/account-baseline/aws, or `aws iam enable-outbound-web-identity-federation`. Or set aws_method to pull."
    }
  }
}
