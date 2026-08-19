# Conditional access is tenant scoped, so there is no subscription, resource group or location
# anywhere in this example. azuread authenticates by OIDC in CI and the az CLI locally.
provider "azuread" {
  use_oidc = true
}
