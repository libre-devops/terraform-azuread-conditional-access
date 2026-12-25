terraform {
  required_version = ">= 1.17.0, < 2.0.0"

  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = ">= 3.9.0, < 4.0.0"
    }
  }

  backend "azurerm" {}
}
