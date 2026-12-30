terraform {
  required_version = ">= 1.17.0, < 2.0.0"

  required_providers {
    ansible = {
      source  = "ansible/ansible"
      version = ">= 1.5.0, < 2.0.0"
    }
    azapi = {
      source  = "Azure/azapi"
      version = ">= 2.11.0, < 3.0.0"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = ">= 3.0.0, < 4.0.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 5.5.0, < 6.0.0"
    }
    local = {
      source  = "hashicorp/local"
      version = ">= 2.5.0, < 3.0.0"
    }
  }
}
