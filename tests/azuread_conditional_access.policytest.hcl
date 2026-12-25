policytest {
  targets = ["azuread_conditional_access.policy.hcl"]
}

# What the module builds for a policy that asks every user for MFA. It adds the break-glass group itself.
resource "azuread_conditional_access_policy" "module_defaults" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = []
      user_risk_levels                     = []
      service_principal_risk_levels        = []
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["mfa"] }]
  }
}

# Emergency access accounts can be excluded one by one.
resource "azuread_conditional_access_policy" "excludes_an_account" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = ["00000000-0000-0000-0000-000000000000"], excluded_groups = null }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["mfa"] }]
  }
}

resource "azuread_conditional_access_policy" "excludes_nobody" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = [] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["mfa"] }]
  }
}

# Every guest is excluded, and no emergency access account.
resource "azuread_conditional_access_policy" "excludes_guests_only" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = ["GuestsOrExternalUsers"], excluded_groups = [] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["mfa"] }]
  }
}

# A policy that is off locks nobody out.
resource "azuread_conditional_access_policy" "disabled_and_excludes_nobody" {
  attrs = {
    state = "disabled"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = [] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["mfa"] }]
  }
}

resource "azuread_conditional_access_policy" "exclusions_left_out" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = null, excluded_groups = null }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["mfa"] }]
  }
}

# A policy for workload identities has no users to lock out.
resource "azuread_conditional_access_policy" "workload_identities" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["None"], excluded_users = null, excluded_groups = null }]
      client_applications                  = [{ included_service_principals = ["ServicePrincipalsInMyTenant"] }]
      devices                              = []
      locations                            = [{ included_locations = ["All"] }]
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

# An empty list narrows nothing.
resource "azuread_conditional_access_policy" "blocks_everybody" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = []
      user_risk_levels                     = []
      service_principal_risk_levels        = []
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = []
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_everybody_in_lower_case" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = []
      user_risk_levels                     = []
      service_principal_risk_levels        = []
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = []
      applications                         = [{ included_applications = ["all"] }]
      users                                = [{ included_users = ["all"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_every_browser" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["browser"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_every_modern_client" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["mobileAppsAndDesktopClients"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "enforces_a_block_of_everybody" {
  expect_failure = true
  attrs = {
    state = "enabled"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "disabled_block_of_everybody" {
  attrs = {
    state = "disabled"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

# The policy in the README.
resource "azuread_conditional_access_policy" "blocks_legacy_authentication" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["exchangeActiveSync", "other"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_some_users" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = null, excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_one_application" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["00000000-0000-0000-0000-000000000000"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_a_user_action" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = null }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_some_locations" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = [{ included_locations = ["00000000-0000-0000-0000-000000000000"] }]
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_some_platforms" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = [{ included_platforms = ["android"], excluded_platforms = null }]
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

# A mistake in the excluded location locks everybody out, so this warns, as the module's check does.
resource "azuread_conditional_access_policy" "blocks_every_location_but_one" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = [{ included_locations = ["All"] }]
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_every_location_but_one_in_lower_case" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = [{ included_locations = ["all"] }]
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

# How Microsoft describes blocking unknown or unsupported platforms.
resource "azuread_conditional_access_policy" "blocks_unsupported_platforms" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = [{ included_platforms = ["all"], excluded_platforms = ["android", "iOS", "macOS", "windows"] }]
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_every_platform" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = [{ included_platforms = ["all"], excluded_platforms = [] }]
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_every_platform_exclusions_left_out" {
  expect_failure = true
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = [{ included_platforms = ["all"], excluded_platforms = null }]
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_some_devices" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = [{ filter = [{ mode = "include", rule = "device.isCompliant -ne True" }] }]
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_risky_sign_ins" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = ["high"]
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_risky_users" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = ["high"]
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_risky_service_principals" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = ["high"]
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_insider_risk" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = "elevated"
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_moderate_insider_risk" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = "moderate"
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_minor_insider_risk" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = "minor"
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_the_device_code_flow" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = ["deviceCodeFlow"]
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

# No grant controls, so nothing is blocked.
resource "azuread_conditional_access_policy" "session_controls_only" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = []
  }
}

# An authentication strength in place of built_in_controls.
resource "azuread_conditional_access_policy" "authentication_strength" {
  attrs = {
    state = "enabledForReportingButNotEnforced"
    conditions = [{
      client_app_types                     = ["all"]
      sign_in_risk_levels                  = null
      user_risk_levels                     = null
      service_principal_risk_levels        = null
      insider_risk_levels                  = null
      authentication_flow_transfer_methods = null
      applications                         = [{ included_applications = ["All"] }]
      users                                = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications                  = []
      devices                              = []
      locations                            = []
      platforms                            = []
    }]
    grant_controls = [{ built_in_controls = null }]
  }
}

# What the module builds when only the required inputs are given.
resource "azuread_named_location" "module_defaults" {
  attrs = {
    ip = [{ ip_ranges = ["10.0.0.0/8"], trusted = false }]
  }
}

# The ranges of the examples, and the widest ranges that pass.
resource "azuread_named_location" "narrow_and_trusted" {
  attrs = {
    ip = [{ ip_ranges = ["203.0.113.0/24", "198.51.100.0/24", "10.1.0.0/16", "2001:db8::/32", "2001:db8::/48"], trusted = true }]
  }
}

resource "azuread_named_location" "broad_and_trusted" {
  expect_failure = true
  attrs = {
    ip = [{ ip_ranges = ["203.0.113.0/24", "10.0.0.0/15"], trusted = true }]
  }
}

resource "azuread_named_location" "single_digit_prefix_and_trusted" {
  expect_failure = true
  attrs = {
    ip = [{ ip_ranges = ["10.0.0.0/8"], trusted = true }]
  }
}

resource "azuread_named_location" "broad_ipv6_and_trusted" {
  expect_failure = true
  attrs = {
    ip = [{ ip_ranges = ["2001:db8::/31"], trusted = true }]
  }
}

resource "azuread_named_location" "ipv6_prefix_in_the_twenties_and_trusted" {
  expect_failure = true
  attrs = {
    ip = [{ ip_ranges = ["2001:db8::/29"], trusted = true }]
  }
}

resource "azuread_named_location" "single_digit_ipv6_prefix_and_trusted" {
  expect_failure = true
  attrs = {
    ip = [{ ip_ranges = ["2000::/9"], trusted = true }]
  }
}

resource "azuread_named_location" "trusted_left_out" {
  attrs = {
    ip = [{ ip_ranges = ["10.0.0.0/8"], trusted = null }]
  }
}

# A location made of countries has no ip block.
resource "azuread_named_location" "countries" {
  attrs = {
    ip = []
  }
}
