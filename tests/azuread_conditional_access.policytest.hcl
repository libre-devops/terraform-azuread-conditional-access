policytest {
  targets = ["azuread_conditional_access.policy.hcl"]
}

# What the module builds for a policy that asks every user for MFA. It adds the break-glass group itself.
resource "azuread_conditional_access_policy" "module_defaults" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["mfa"] }]
  }
}

# Emergency access accounts can be excluded one by one.
resource "azuread_conditional_access_policy" "excludes_an_account" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = ["00000000-0000-0000-0000-000000000000"], excluded_groups = null }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["mfa"] }]
  }
}

resource "azuread_conditional_access_policy" "excludes_nobody" {
  expect_failure = true
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = [] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["mfa"] }]
  }
}

resource "azuread_conditional_access_policy" "exclusions_left_out" {
  expect_failure = true
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = null, excluded_groups = null }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["mfa"] }]
  }
}

# A policy for workload identities has no users to lock out.
resource "azuread_conditional_access_policy" "workload_identities" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["None"], excluded_users = null, excluded_groups = null }]
      client_applications = [{ included_service_principals = ["ServicePrincipalsInMyTenant"] }]
      devices             = []
      locations           = [{ included_locations = ["All"] }]
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_everybody" {
  expect_failure = true
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_every_browser" {
  expect_failure = true
  attrs = {
    conditions = [{
      client_app_types    = ["browser"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

# The policy in the README.
resource "azuread_conditional_access_policy" "blocks_legacy_authentication" {
  attrs = {
    conditions = [{
      client_app_types    = ["exchangeActiveSync", "other"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_some_users" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = null, excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_one_application" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["00000000-0000-0000-0000-000000000000"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_a_user_action" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = null }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_some_locations" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = [{ included_locations = ["00000000-0000-0000-0000-000000000000"] }]
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_some_platforms" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = [{ included_platforms = ["android"], excluded_platforms = null }]
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

# A mistake in the excluded location locks everybody out, so this warns, as the module's check does.
resource "azuread_conditional_access_policy" "blocks_every_location_but_one" {
  expect_failure = true
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = [{ included_locations = ["All"] }]
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

# How Microsoft describes blocking unknown or unsupported platforms.
resource "azuread_conditional_access_policy" "blocks_unsupported_platforms" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = [{ included_platforms = ["all"], excluded_platforms = ["android", "iOS", "macOS", "windows"] }]
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_every_platform" {
  expect_failure = true
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = [{ included_platforms = ["all"], excluded_platforms = [] }]
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_every_platform_exclusions_left_out" {
  expect_failure = true
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = [{ included_platforms = ["all"], excluded_platforms = null }]
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_some_devices" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = [{ filter = [{ mode = "include", rule = "device.isCompliant -ne True" }] }]
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_risky_sign_ins" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = ["high"]
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

resource "azuread_conditional_access_policy" "blocks_risky_users" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = ["high"]
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = [{ built_in_controls = ["block"] }]
  }
}

# No grant controls, so nothing is blocked.
resource "azuread_conditional_access_policy" "session_controls_only" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
    }]
    grant_controls = []
  }
}

# An authentication strength in place of built_in_controls.
resource "azuread_conditional_access_policy" "authentication_strength" {
  attrs = {
    conditions = [{
      client_app_types    = ["all"]
      sign_in_risk_levels = null
      user_risk_levels    = null
      applications        = [{ included_applications = ["All"] }]
      users               = [{ included_users = ["All"], excluded_users = [], excluded_groups = ["00000000-0000-0000-0000-000000000000"] }]
      client_applications = []
      devices             = []
      locations           = []
      platforms           = []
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

# The ranges of the examples, and the widest range that passes.
resource "azuread_named_location" "narrow_and_trusted" {
  attrs = {
    ip = [{ ip_ranges = ["203.0.113.0/24", "198.51.100.0/24", "10.1.0.0/16"], trusted = true }]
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
