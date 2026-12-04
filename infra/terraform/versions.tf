terraform {
  required_version = ">= 1.9.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.12"
    }
  }
}

provider "azurerm" {
  features {}
  # Entra ID (not shared keys) for the snapshot storage data plane.
  storage_use_azuread = true
  subscription_id     = var.subscription_id
}
