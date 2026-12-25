# What the module refuses. Each run breaks one rule in one way, so that it fails when the rule goes.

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
    client_applications = { included_service_principals = ["22222222-2222-2222-2222-222222222222"] }
  }
  block = { built_in_controls = ["block"] }
  mfa   = { built_in_controls = ["mfa"] }
}

# The other side of the rules: unusual, and allowed.
run "let_through" {
  command = plan

  variables {
    named_locations = {
      "widest" = { ip = { ip_ranges = ["10.0.0.0/9", "2000::/9"] } }
    }

    authentication_strength_policies = {
      "strong" = { allowed_combinations = ["fido2"] }
    }

    conditional_access_policies = {
      "word the module does not know" = { conditions = merge(var.everybody, { applications = { included_applications = ["SomethingNew"] } }), grant_controls = var.mfa }
      "exclude filter beside All"     = { conditions = merge(var.everybody, { applications = { included_applications = ["All"], filter = { mode = "exclude", rule = "x" } } }), grant_controls = var.mfa }
      "include filter beside one"     = { conditions = merge(var.everybody, { applications = { included_applications = ["Office365"], filter = { mode = "include", rule = "x" } } }), grant_controls = var.mfa }
      "guests beside a group"         = { conditions = merge(var.everybody, { users = { included_groups = ["11111111-1111-1111-1111-111111111111"], included_guests_or_external_users = { guest_or_external_user_types = ["serviceProvider"] } } }), grant_controls = var.mfa }
      "every user but guests"         = { conditions = merge(var.everybody, { users = { included_users = ["All"], excluded_guests_or_external_users = { guest_or_external_user_types = ["serviceProvider"] } } }), grant_controls = var.mfa }
      "service principals by filter"  = { conditions = merge(var.workload, { client_applications = { filter = { mode = "include", rule = "x" } } }), grant_controls = var.block }
      "custom control alone"          = { conditions = var.everybody, grant_controls = { custom_authentication_factors = ["a factor"] } }
      "terms of use alone"            = { conditions = var.everybody, grant_controls = { terms_of_use = ["11111111-1111-1111-1111-111111111111"] } }
      "strength and a control"        = { conditions = var.everybody, grant_controls = { operator = "AND", built_in_controls = ["compliantDevice"], authentication_strength_key = "strong" } }
      "one of two controls"           = { conditions = var.everybody, grant_controls = { operator = "OR", built_in_controls = ["mfa", "compliantDevice"] } }
      "password change"               = { conditions = merge(var.everybody, { user_risk_levels = ["high"] }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } }
      "password change every time"    = { conditions = merge(var.everybody, { user_risk_levels = ["high"] }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] }, session_controls = { sign_in_frequency_interval = "everyTime" } }
      "device registration"           = { conditions = merge(var.everybody, { applications = { included_user_actions = ["urn:user:registerdevice"] } }), grant_controls = { authentication_strength_key = "strong" } }
      "security information"          = { conditions = merge(var.everybody, { applications = { included_user_actions = ["urn:user:registersecurityinfo"] } }), grant_controls = var.block }
      "ids in capitals"               = { conditions = merge(var.everybody, { users = { included_groups = ["ABCDEF01-1111-1111-1111-111111111111"], excluded_users = ["GuestsOrExternalUsers", "ABCDEF01-1111-1111-1111-111111111111"] } }), grant_controls = var.mfa }
      "every time"                    = { conditions = var.everybody, session_controls = { sign_in_frequency_interval = "everyTime" } }
      "frequency"                     = { conditions = var.everybody, session_controls = { sign_in_frequency = 1, sign_in_frequency_period = "hours" } }
      "app enforced restrictions"     = { conditions = merge(var.everybody, { applications = { included_applications = ["Office365"] } }), session_controls = { application_enforced_restrictions_enabled = true } }
      "cloud app security"            = { conditions = var.everybody, session_controls = { cloud_app_security_policy = "monitorOnly" } }
      "no resilience defaults"        = { conditions = var.everybody, session_controls = { disable_resilience_defaults = true } }
    }
  }

  assert {
    condition     = length(azuread_conditional_access_policy.this) == length(var.conditional_access_policies)
    error_message = "All of these should be allowed."
  }
}

# ---------------------------------------------------------------------------------------------
# break_glass_group_object_ids
# ---------------------------------------------------------------------------------------------
run "emergency_access_group_by_name" {
  command = plan

  variables {
    break_glass_group_object_ids = ["Emergency access"]
  }

  expect_failures = [var.break_glass_group_object_ids]
}

run "emergency_access_group_of_zeros" {
  command = plan

  variables {
    break_glass_group_object_ids = ["99999999-9999-9999-9999-999999999999", "00000000-0000-0000-0000-000000000000"]
  }

  expect_failures = [var.break_glass_group_object_ids]
}

run "policy_for_users_without_an_emergency_access_group" {
  command = plan

  variables {
    break_glass_group_object_ids = []

    conditional_access_policies = {
      "users"    = { conditions = var.everybody, grant_controls = var.mfa }
      "workload" = { conditions = var.workload, grant_controls = var.block }
    }
  }

  expect_failures = [var.conditional_access_policies]
}

# ---------------------------------------------------------------------------------------------
# named_locations and authentication_strength_policies
# ---------------------------------------------------------------------------------------------
run "location_without_a_range" {
  command = plan

  variables {
    named_locations = { "l" = { ip = { ip_ranges = [] } } }
  }

  expect_failures = [var.named_locations]
}

run "ipv4_range_of_8" {
  command = plan

  variables {
    named_locations = { "l" = { ip = { ip_ranges = ["203.0.113.0/24", "10.0.0.0/8"] } } }
  }

  expect_failures = [var.named_locations]
}

run "ipv6_range_of_8" {
  command = plan

  variables {
    named_locations = { "l" = { ip = { ip_ranges = ["2000::/8"] } } }
  }

  expect_failures = [var.named_locations]
}

run "address_without_a_prefix" {
  command = plan

  variables {
    named_locations = { "l" = { ip = { ip_ranges = ["203.0.113.1"] } } }
  }

  expect_failures = [var.named_locations]
}

run "location_without_a_country" {
  command = plan

  variables {
    named_locations = { "l" = { country = { countries_and_regions = [] } } }
  }

  expect_failures = [var.named_locations]
}

run "country_by_name" {
  command = plan

  variables {
    named_locations = { "l" = { country = { countries_and_regions = ["GB", "Ireland"] } } }
  }

  expect_failures = [var.named_locations]
}

run "country_in_lower_case" {
  command = plan

  variables {
    named_locations = { "l" = { country = { countries_and_regions = ["gb"] } } }
  }

  expect_failures = [var.named_locations]
}

run "strength_without_a_combination" {
  command = plan

  variables {
    authentication_strength_policies = { "s" = { allowed_combinations = [] } }
  }

  expect_failures = [var.authentication_strength_policies]
}

# ---------------------------------------------------------------------------------------------
# conditions.applications
# ---------------------------------------------------------------------------------------------
run "no_application" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { included_applications = [], included_user_actions = [] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "applications_and_a_user_action" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { included_applications = ["Office365"], included_user_actions = ["urn:user:registerdevice"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "exclude_filter_and_no_application" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { filter = { mode = "exclude", rule = "x" } } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "include_filter_beside_all" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { included_applications = ["All"], filter = { mode = "include", rule = "x" } } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

# ---------------------------------------------------------------------------------------------
# conditions.users and conditions.client_applications
# ---------------------------------------------------------------------------------------------
run "nobody" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = [], excluded_users = ["GuestsOrExternalUsers"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "guests_beside_all" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["All"], included_guests_or_external_users = { guest_or_external_user_types = ["serviceProvider"] } } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "guests_beside_guests" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["GuestsOrExternalUsers"], included_guests_or_external_users = { guest_or_external_user_types = ["serviceProvider"] } } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "guests_beside_none" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["None"], included_guests_or_external_users = { guest_or_external_user_types = ["serviceProvider"] } } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "guests_of_no_organisation" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_guests_or_external_users = { guest_or_external_user_types = ["serviceProvider"], external_tenants = { membership_kind = "enumerated" } } } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "excluded_guests_of_no_organisation" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["All"], excluded_guests_or_external_users = { guest_or_external_user_types = ["serviceProvider"], external_tenants = { membership_kind = "enumerated" } } } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "user_by_name" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["someone@example.com"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "excluded_user_by_name" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["All"], excluded_users = ["someone@example.com"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "group_by_name" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_groups = ["Finance"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "excluded_group_by_name" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["All"], excluded_groups = ["Finance"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "role_by_name" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_roles = ["Global Administrator"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "excluded_role_by_name" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["All"], excluded_roles = ["Global Administrator"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "every_role" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_roles = ["All"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "every_group" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_groups = ["All"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "every_group_excluded" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["All"], excluded_groups = ["None"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "every_role_excluded" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["All"], excluded_roles = ["None"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "workload_policy_for_a_user" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.workload, { users = { included_users = ["None", "11111111-1111-1111-1111-111111111111"] } }), grant_controls = var.block } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "workload_policy_for_a_group" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.workload, { users = { included_users = ["None"], included_groups = ["11111111-1111-1111-1111-111111111111"] } }), grant_controls = var.block } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "workload_policy_for_a_role" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.workload, { users = { included_users = ["None"], included_roles = ["11111111-1111-1111-1111-111111111111"] } }), grant_controls = var.block } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "workload_policy_that_asks_for_mfa" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.workload, grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "workload_policy_with_session_controls_only" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.workload, session_controls = { sign_in_frequency_interval = "everyTime" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

# ---------------------------------------------------------------------------------------------
# Conditions that include nothing, and keys that lead nowhere
# ---------------------------------------------------------------------------------------------
run "no_client_app_type" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { client_app_types = [] }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "no_platform" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { platforms = { included_platforms = [], excluded_platforms = ["linux"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "no_location" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { locations = { excluded_locations = ["AllTrusted"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "no_included_guest_type" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_groups = ["11111111-1111-1111-1111-111111111111"], included_guests_or_external_users = { guest_or_external_user_types = [] } } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "no_excluded_guest_type" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["All"], excluded_guests_or_external_users = { guest_or_external_user_types = [] } } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "no_service_principal" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.workload, { client_applications = { excluded_service_principals = ["22222222-2222-2222-2222-222222222222"] } }), grant_controls = var.block } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "included_location_key_that_is_not_there" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { locations = { included_location_keys = ["nowhere"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "excluded_location_key_that_is_not_there" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { locations = { included_locations = ["All"], excluded_location_keys = ["nowhere"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

# ---------------------------------------------------------------------------------------------
# Keywords in the wrong case, each in a place where it can be written
# ---------------------------------------------------------------------------------------------
run "keyword_all" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["all"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "keyword_none" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["none"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "keyword_guests_or_external_users" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { users = { included_users = ["All"], excluded_users = ["guestsOrExternalUsers"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "keyword_microsoft_admin_portals" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { included_applications = ["microsoftAdminPortals"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "keyword_office365" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { included_applications = ["All"], excluded_applications = ["office365"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "keyword_registerdevice" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { included_user_actions = ["urn:user:registerDevice"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "keyword_registersecurityinfo" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { included_user_actions = ["urn:user:registerSecurityInfo"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "keyword_in_an_included_location" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { locations = { included_locations = ["ALL"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "keyword_all_trusted" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { locations = { included_locations = ["All"], excluded_locations = ["allTrusted"] } }), grant_controls = var.mfa } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "keyword_service_principals_in_my_tenant" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.workload, { client_applications = { included_service_principals = ["servicePrincipalsInMyTenant"] } }), grant_controls = var.block } }
  }

  expect_failures = [var.conditional_access_policies]
}

# ---------------------------------------------------------------------------------------------
# grant_controls
# ---------------------------------------------------------------------------------------------
run "no_control" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = { operator = "OR", built_in_controls = [] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "two_controls_without_an_operator" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = { built_in_controls = ["mfa", "compliantDevice"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "a_control_and_a_strength_without_an_operator" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = { built_in_controls = ["compliantDevice"], authentication_strength_policy_id = "/policies/authenticationStrengthPolicies/cccccccc-0000-0000-0000-000000000000" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "block_beside_a_built_in_control" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = { operator = "OR", built_in_controls = ["block", "mfa"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "block_beside_a_custom_control" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = { operator = "OR", built_in_controls = ["block"], custom_authentication_factors = ["a factor"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "block_beside_terms_of_use" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = { operator = "OR", built_in_controls = ["block"], terms_of_use = ["11111111-1111-1111-1111-111111111111"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "block_beside_a_strength" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = { operator = "OR", built_in_controls = ["block"], authentication_strength_policy_id = "/policies/authenticationStrengthPolicies/cccccccc-0000-0000-0000-000000000000" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "mfa_beside_the_key_of_a_strength" {
  command = plan

  variables {
    authentication_strength_policies = { "strong" = { allowed_combinations = ["fido2"] } }
    conditional_access_policies      = { "p" = { conditions = var.everybody, grant_controls = { operator = "OR", built_in_controls = ["mfa"], authentication_strength_key = "strong" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "mfa_beside_the_id_of_a_strength" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = { operator = "OR", built_in_controls = ["mfa"], authentication_strength_policy_id = "/policies/authenticationStrengthPolicies/cccccccc-0000-0000-0000-000000000000" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "key_and_id_of_a_strength" {
  command = plan

  variables {
    authentication_strength_policies = { "strong" = { allowed_combinations = ["fido2"] } }
    conditional_access_policies      = { "p" = { conditions = var.everybody, grant_controls = { operator = "OR", authentication_strength_key = "strong", authentication_strength_policy_id = "/policies/authenticationStrengthPolicies/cccccccc-0000-0000-0000-000000000000" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "strength_key_that_is_not_there" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = { authentication_strength_key = "nothing" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_without_mfa" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"] }), grant_controls = { operator = "AND", built_in_controls = ["passwordChange", "compliantDevice"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_with_a_third_control" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"] }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange", "compliantDevice"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_or_mfa" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"] }), grant_controls = { operator = "OR", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_without_user_risk" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_for_one_application" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"], applications = { included_applications = ["Office365"] } }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_but_for_one_application" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"], applications = { included_applications = ["All"], excluded_applications = ["Office365"] } }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_for_browsers" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"], client_app_types = ["browser"] }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_beside_sign_in_risk" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"], sign_in_risk_levels = ["high"] }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_beside_insider_risk" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"], insider_risk_levels = "elevated" }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_beside_device_code_flow" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"], authentication_flow_transfer_methods = ["deviceCodeFlow"] }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_on_one_platform" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"], platforms = { included_platforms = ["linux"] } }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_outside_trusted_locations" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"], locations = { included_locations = ["All"], excluded_locations = ["AllTrusted"] } }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_on_some_devices" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"], devices = { filter = { mode = "include", rule = "x" } } }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_every_hour" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"] }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] }, session_controls = { sign_in_frequency = 1, sign_in_frequency_period = "hours" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_with_a_persistent_browser" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"] }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] }, session_controls = { persistent_browser_mode = "never" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "password_change_every_time_with_app_control" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { user_risk_levels = ["high"] }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "passwordChange"] }, session_controls = { sign_in_frequency_interval = "everyTime", cloud_app_security_policy = "monitorOnly" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "block_of_device_registration" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { included_user_actions = ["urn:user:registerdevice"] } }), grant_controls = var.block } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "compliant_device_to_register_a_device" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { included_user_actions = ["urn:user:registerdevice"] } }), grant_controls = { operator = "AND", built_in_controls = ["mfa", "compliantDevice"] } } }
  }

  expect_failures = [var.conditional_access_policies]
}

# ---------------------------------------------------------------------------------------------
# session_controls
# ---------------------------------------------------------------------------------------------
run "session_controls_that_switch_nothing_on" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, grant_controls = var.mfa, session_controls = { application_enforced_restrictions_enabled = false, sign_in_frequency_interval = "timeBased" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "persistent_browser_for_one_application" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = merge(var.everybody, { applications = { included_applications = ["Office365"] } }), session_controls = { persistent_browser_mode = "never" } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "every_time_beside_app_enforced_restrictions" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, session_controls = { sign_in_frequency_interval = "everyTime", application_enforced_restrictions_enabled = true } } }
  }

  expect_failures = [var.conditional_access_policies]
}

run "every_time_without_resilience_defaults" {
  command = plan

  variables {
    conditional_access_policies = { "p" = { conditions = var.everybody, session_controls = { sign_in_frequency_interval = "everyTime", disable_resilience_defaults = true } } }
  }

  expect_failures = [var.conditional_access_policies]
}
