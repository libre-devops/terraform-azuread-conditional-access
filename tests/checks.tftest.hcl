# What the module warns about. Each run holds the shapes that have to warn next to the ones that must not, and
# compares the names in the warning.

mock_provider "azuread" {}

variables {
  break_glass_group_object_ids = ["99999999-9999-9999-9999-999999999999"]

  # Not inputs of the module: the parts that most policies below have in common.
  everybody = {
    applications = { included_applications = ["All"] }
    users        = { included_users = ["All"] }
  }
  workload = {
    applications        = { included_applications = ["All"] }
    users               = { included_users = ["None"] }
    client_applications = { included_service_principals = ["ServicePrincipalsInMyTenant"] }
  }
  block = { built_in_controls = ["block"] }
  mfa   = { built_in_controls = ["mfa"] }
}

run "quiet_about_ordinary_policies" {
  command = plan

  variables {
    named_locations = {
      "office" = { ip = { ip_ranges = ["203.0.113.0/24"], trusted = true } }
    }

    conditional_access_policies = {
      "legacy authentication" = {
        state          = "enabled"
        conditions     = merge(var.everybody, { client_app_types = ["exchangeActiveSync", "other"] })
        grant_controls = var.block
      }

      "mfa outside the office" = {
        conditions     = merge(var.everybody, { locations = { included_locations = ["All"], excluded_location_keys = ["office"] } })
        grant_controls = var.mfa
      }

      # Meant as they are, and said so.
      "no access from outside" = {
        conditions = merge(var.everybody, {
          applications = { included_applications = ["All"], excluded_applications = ["Office365"] }
          locations    = { included_locations = ["All"], excluded_locations = ["AllTrusted"] }
        })
        grant_controls = var.block
      }

      "no service principals from outside" = {
        state          = "enabled"
        conditions     = merge(var.workload, { locations = { included_locations = ["All"], excluded_locations = ["AllTrusted"] } })
        grant_controls = var.block
      }
    }

    enforcement_acknowledged = ["legacy authentication", "no access from outside", "no service principals from outside"]
  }

  assert {
    condition     = length(concat(local.unacknowledged_policies, local.unknown_acknowledgements, local.tenant_wide_blocks, local.service_principal_blocks, local.broad_exempt_ranges)) == 0
    error_message = "None of this should warn."
  }
}

run "enforcement_that_nobody_acknowledged" {
  command = plan

  variables {
    conditional_access_policies = {
      "acknowledged" = { state = "enabled", conditions = var.everybody, grant_controls = var.mfa }
      "forgotten"    = { state = "enabled", conditions = var.everybody, grant_controls = var.mfa }
      "report-only"  = { conditions = var.everybody, grant_controls = var.mfa }
      "disabled"     = { state = "disabled", conditions = var.everybody, grant_controls = var.mfa }
    }

    enforcement_acknowledged = ["acknowledged"]
  }

  expect_failures = [check.enforcement_is_acknowledged]

  assert {
    condition     = local.unacknowledged_policies == tolist(["forgotten"])
    error_message = "The warning should name the one policy that is enabled and not acknowledged."
  }
}

run "acknowledged_key_of_no_policy" {
  command = plan

  variables {
    conditional_access_policies = {
      "enforced"    = { state = "enabled", conditions = var.everybody, grant_controls = var.mfa }
      "report-only" = { conditions = var.everybody, grant_controls = var.mfa }
    }

    enforcement_acknowledged = ["enforced", "report-only", "renamed since"]
  }

  expect_failures = [check.acknowledged_policies_exist]

  assert {
    condition     = local.unknown_acknowledgements == tolist(["renamed since"])
    error_message = "The warning should name the key without a policy. A key of a policy in report-only is fine."
  }
}

run "blocks_of_every_user" {
  command = plan

  variables {
    named_locations = {
      "office" = { ip = { ip_ranges = ["203.0.113.0/24"] } }
    }

    conditional_access_policies = {
      "warns: enabled"                = { state = "enabled", conditions = var.everybody, grant_controls = var.block }
      "warns: report-only"            = { conditions = var.everybody, grant_controls = var.block }
      "warns: browsers"               = { conditions = merge(var.everybody, { client_app_types = ["browser", "other"] }), grant_controls = var.block }
      "warns: modern clients"         = { conditions = merge(var.everybody, { client_app_types = ["mobileAppsAndDesktopClients"] }), grant_controls = var.block }
      "warns: but for an application" = { conditions = merge(var.everybody, { applications = { included_applications = ["All"], excluded_applications = ["Office365"] } }), grant_controls = var.block }
      "warns: but for a location"     = { conditions = merge(var.everybody, { locations = { included_locations = ["All"], excluded_location_keys = ["office"] } }), grant_controls = var.block }
      "warns: all platforms"          = { conditions = merge(var.everybody, { platforms = { included_platforms = ["all"] } }), grant_controls = var.block }

      "disabled"              = { state = "disabled", conditions = var.everybody, grant_controls = var.block }
      "no block"              = { conditions = var.everybody, grant_controls = var.mfa }
      "session controls only" = { conditions = var.everybody, session_controls = { persistent_browser_mode = "never" } }
      "legacy authentication" = { conditions = merge(var.everybody, { client_app_types = ["exchangeActiveSync", "other"] }), grant_controls = var.block }
      "some users"            = { conditions = merge(var.everybody, { users = { included_groups = ["11111111-1111-1111-1111-111111111111"] } }), grant_controls = var.block }
      "one application"       = { conditions = merge(var.everybody, { applications = { included_applications = ["Office365"] } }), grant_controls = var.block }
      "user action"           = { conditions = merge(var.everybody, { applications = { included_user_actions = ["urn:user:registersecurityinfo"] } }), grant_controls = var.block }
      "one location"          = { conditions = merge(var.everybody, { locations = { included_location_keys = ["office"] } }), grant_controls = var.block }
      "one platform"          = { conditions = merge(var.everybody, { platforms = { included_platforms = ["linux"] } }), grant_controls = var.block }
      "unknown platforms"     = { conditions = merge(var.everybody, { platforms = { included_platforms = ["all"], excluded_platforms = ["android", "iOS", "linux", "macOS", "windows"] } }), grant_controls = var.block }
      "some devices"          = { conditions = merge(var.everybody, { devices = { filter = { mode = "include", rule = "device.isCompliant -ne True" } } }), grant_controls = var.block }
      "risky sign-ins"        = { conditions = merge(var.everybody, { sign_in_risk_levels = ["high"] }), grant_controls = var.block }
      "risky users"           = { conditions = merge(var.everybody, { user_risk_levels = ["high"] }), grant_controls = var.block }
      "insider risk"          = { conditions = merge(var.everybody, { insider_risk_levels = "elevated" }), grant_controls = var.block }
      "device code flow"      = { conditions = merge(var.everybody, { authentication_flow_transfer_methods = ["deviceCodeFlow"] }), grant_controls = var.block }
      "acknowledged"          = { state = "enabled", conditions = var.everybody, grant_controls = var.block }
    }

    enforcement_acknowledged = ["acknowledged"]
  }

  expect_failures = [check.tenant_wide_block_is_intentional, check.enforcement_is_acknowledged]

  assert {
    condition     = local.tenant_wide_blocks == sort([for key in keys(var.conditional_access_policies) : key if startswith(key, "warns: ")])
    error_message = "The warning should name the policies whose key starts with warns, and no other."
  }
}

run "blocks_of_every_service_principal" {
  command = plan

  variables {
    conditional_access_policies = {
      "warns: enabled"            = { state = "enabled", conditions = var.workload, grant_controls = var.block }
      "warns: report-only"        = { conditions = var.workload, grant_controls = var.block }
      "warns: but for a location" = { conditions = merge(var.workload, { locations = { included_locations = ["All"], excluded_locations = ["AllTrusted"] } }), grant_controls = var.block }

      "disabled"        = { state = "disabled", conditions = var.workload, grant_controls = var.block }
      "one application" = { conditions = merge(var.workload, { applications = { included_applications = ["Office365"] } }), grant_controls = var.block }
      "one location"    = { conditions = merge(var.workload, { locations = { included_locations = ["AllTrusted"] } }), grant_controls = var.block }
      "risky ones"      = { conditions = merge(var.workload, { service_principal_risk_levels = ["high"] }), grant_controls = var.block }
      "named ones"      = { conditions = merge(var.workload, { client_applications = { included_service_principals = ["22222222-2222-2222-2222-222222222222"] } }), grant_controls = var.block }
      "but for one"     = { conditions = merge(var.workload, { client_applications = { included_service_principals = ["ServicePrincipalsInMyTenant"], excluded_service_principals = ["22222222-2222-2222-2222-222222222222"] } }), grant_controls = var.block }
      "but for a rule"  = { conditions = merge(var.workload, { client_applications = { included_service_principals = ["ServicePrincipalsInMyTenant"], filter = { mode = "exclude", rule = "x" } } }), grant_controls = var.block }
      "acknowledged"    = { state = "enabled", conditions = var.workload, grant_controls = var.block }
    }

    enforcement_acknowledged = ["acknowledged"]
  }

  expect_failures = [check.service_principal_block_is_intentional, check.enforcement_is_acknowledged]

  assert {
    condition     = local.service_principal_blocks == sort([for key in keys(var.conditional_access_policies) : key if startswith(key, "warns: ")])
    error_message = "The warning should name the policies whose key starts with warns, and no other."
  }
}

run "wide_ranges_that_get_past_a_control" {
  command = plan

  variables {
    named_locations = {
      "trusted"              = { ip = { ip_ranges = ["10.0.0.0/16", "10.0.0.0/15", "2001:db8::/32", "2001:db8::/31"], trusted = true } }
      "excluded"             = { ip = { ip_ranges = ["20.0.0.0/9"] } }
      "excluded and trusted" = { ip = { ip_ranges = ["30.0.0.0/9"], trusted = true } }
      "excluded and narrow"  = { ip = { ip_ranges = ["203.0.113.0/24"] } }
      "excluded country"     = { country = { countries_and_regions = ["GB"] } }
      "included"             = { ip = { ip_ranges = ["40.0.0.0/9"] } }
    }

    conditional_access_policies = {
      "p" = {
        conditions = merge(var.everybody, {
          locations = {
            included_locations     = ["All"]
            included_location_keys = ["included"]
            excluded_location_keys = ["excluded and narrow", "excluded", "excluded and trusted", "excluded country"]
          }
        })
        grant_controls = var.mfa
      }

      "without locations" = { conditions = var.everybody, grant_controls = var.mfa }
    }
  }

  expect_failures = [check.exempt_ranges_are_narrow]

  assert {
    condition     = local.broad_exempt_ranges == tolist(["excluded (20.0.0.0/9)", "excluded and trusted (30.0.0.0/9)", "trusted (10.0.0.0/15)", "trusted (2001:db8::/31)"])
    error_message = "The warning should name each range wider than /16 (IPv4) or /32 (IPv6) once, of the trusted and of the excluded locations."
  }
}
