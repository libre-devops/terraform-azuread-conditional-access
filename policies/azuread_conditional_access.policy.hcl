# What keeps conditional access from locking everybody out, or letting too many past. In an HCP Terraform or
# Terraform Enterprise policy set they check every azuread_conditional_access_policy and
# azuread_named_location in a plan, whichever module or resource block it comes from.
policy {
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = ">= 3.9.0, < 4.0.0"
    }
  }
}

resource_policy "azuread_conditional_access_policy" "emergency_access_excluded" {
  enforcement_level = "advisory"

  # Policies for users. One with client_applications is about workload identities.
  filter = core::alltrue([for conditions in attrs.conditions : core::length(conditions.client_applications) == 0])

  locals {
    users = core::flatten([for conditions in attrs.conditions : conditions.users])
    # GuestsOrExternalUsers stands for every guest, and is no emergency access account.
    excludes_users = core::anytrue([
      for users in local.users : users.excluded_users != null ? core::anytrue([
        for user in users.excluded_users : core::lower(core::valuetostring(user)) != "guestsorexternalusers"
      ]) : false
    ])
    excludes_groups = core::anytrue([for users in local.users : users.excluded_groups != null ? core::length(users.excluded_groups) > 0 : false])
  }

  enforce {
    condition     = core::anytrue([attrs.state == "disabled", local.excludes_users, local.excludes_groups])
    error_message = "Add the emergency access group to excluded_groups, or its accounts to excluded_users, in the users block, so that a mistake in the policy does not lock every administrator out of the tenant. Ignore this for a policy that can never apply to an administrator, such as one for guests."
  }
}

resource_policy "azuread_conditional_access_policy" "no_tenant_wide_block" {
  enforcement_level = "advisory"

  locals {
    blocks = core::anytrue([
      for controls in attrs.grant_controls : controls.built_in_controls != null ? core::contains(controls.built_in_controls, "block") : false
    ])
    # Entra ID takes All in any case.
    every_user = core::anytrue([
      for users in core::flatten([for conditions in attrs.conditions : conditions.users]) :
      users.included_users != null ? core::contains([for user in users.included_users : core::lower(user)], "all") : false
    ])
    every_application = core::anytrue([
      for applications in core::flatten([for conditions in attrs.conditions : conditions.applications]) :
      applications.included_applications != null ? core::contains([for application in applications.included_applications : core::lower(application)], "all") : false
    ])
    # Blocking only the clients of legacy authentication is a normal policy.
    interactive_sign_in = core::anytrue([
      for type in core::flatten([for conditions in attrs.conditions : conditions.client_app_types]) :
      core::contains(["all", "browser", "mobileAppsAndDesktopClients"], type)
    ])
    # Every location but a few is still nearly everybody: one wrong range locks the tenant out.
    some_locations = core::anytrue([
      for locations in core::flatten([for conditions in attrs.conditions : conditions.locations]) :
      core::contains([for location in locations.included_locations : core::lower(location)], "all") == false
    ])
    # Every platform but the known ones is how to block unsupported devices.
    some_platforms = core::anytrue([
      for platforms in core::flatten([for conditions in attrs.conditions : conditions.platforms]) :
      core::contains(platforms.included_platforms, "all") ? (platforms.excluded_platforms != null ? core::length(platforms.excluded_platforms) > 0 : false) : true
    ])
    # When insider_risk_levels is left out, the first plan does not know it. As text it is "(unknown)" then,
    # which matches nothing here and does not hold up the answer.
    devices_risk_or_flows = core::anytrue([
      for conditions in attrs.conditions : core::anytrue([
        core::length(conditions.devices) > 0,
        conditions.sign_in_risk_levels != null ? core::length(conditions.sign_in_risk_levels) > 0 : false,
        conditions.user_risk_levels != null ? core::length(conditions.user_risk_levels) > 0 : false,
        conditions.service_principal_risk_levels != null ? core::length(conditions.service_principal_risk_levels) > 0 : false,
        core::contains(["minor", "moderate", "elevated"], core::valuetostring(conditions.insider_risk_levels)),
        conditions.authentication_flow_transfer_methods != null ? core::length(conditions.authentication_flow_transfer_methods) > 0 : false,
      ])
    ])
  }

  enforce {
    condition = core::anytrue([
      attrs.state == "disabled",
      !core::alltrue([local.blocks, local.every_user, local.every_application, local.interactive_sign_in]),
      local.some_locations,
      local.some_platforms,
      local.devices_risk_or_flows,
    ])
    error_message = "Narrow this policy with client_app_types or another condition, because it blocks every user from every application. Ignore this if you mean to block every location except the ones in excluded_locations."
  }
}

resource_policy "azuread_named_location" "trusted_ranges_are_narrow" {
  enforcement_level = "advisory"

  locals {
    trusted_ranges = core::flatten([for ip in attrs.ip : ip.ip_ranges if ip.trusted == true])
  }

  enforce {
    # IPv4 ranges with a prefix from /0 to /15, and IPv6 ranges, which have a colon, from /0 to /31.
    condition     = core::alltrue([for range in local.trusted_ranges : core::length(core::regexall("^[0-9.]+/([0-9]|1[0-5])$|:.*/([12]?[0-9]|3[01])$", range)) == 0])
    error_message = "Keep every IPv4 range in the ip_ranges of a trusted location at /16 or narrower, and every IPv6 range at /32 or narrower, because everybody inside it gets past a control that exempts trusted locations."
  }
}
