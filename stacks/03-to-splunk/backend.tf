# State lives in an Azure storage account, read and written with Microsoft Entra ID and never a
# storage key, so the state account can keep shared keys off. Whoever runs Terraform needs Storage
# Blob Data Contributor on it. `just plan` names the account, container and key at init with
# -backend-config; to plan without the remote state, see backend_override.tf.example.
terraform {
  backend "azurerm" {
    use_azuread_auth = true
  }
}
