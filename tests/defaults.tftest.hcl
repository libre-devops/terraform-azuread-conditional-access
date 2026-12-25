# What the module sends. The provider is mocked, so this needs no sign-in and no tenant:
#   terraform init -backend=false && terraform test
#
# rules.tftest.hcl has what the module refuses, checks.tftest.hcl what it warns about.

mock_provider "azuread" {
  mock_resource "azuread_named_location" {
    defaults = { object_id = "aaaaaaaa-0000-0000-0000-000000000000" }
  }

  # The provider takes a strength only by an id of this form.
  mock_resource "azuread_authentication_strength_policy" {
    defaults = { id = "/policies/authenticationStrengthPolicies/bbbbbbbb-0000-0000-0000-000000000000" }
  }
}

variables {
  break_glass_group_object_ids = ["99999999-9999-9999-9999-999999999999"]

  # Not inputs of the module: the parts that most policies below have in common.
  everybody = {
    applications = { included_applications = ["All"] }
    users        = { included_users = ["All"] }
  }
  mfa   = { built_in_controls = ["mfa"] }
  block = { built_in_controls = ["block"] }
}

run "nothing_given_creates_nothing" {
  command = plan

  assert {
    condition     = length(azuread_conditional_access_policy.this) + length(azuread_named_location.this) + length(azuread_authentication_strength_policy.this) == 0
    error_message = "Without policies, locations or strengths there should be nothing to create."
  }

  assert {
    condition     = output.break_glass_group_object_ids == tolist(["99999999-9999-9999-9999-999999999999"])
    error_message = "break_glass_group_object_ids should give back the groups."
  }
}

run "null_means_the_default" {
  command = plan

  variables {
    break_glass_group_object_ids     = null
    named_locations                  = null
    authentication_strength_policies = null
    conditional_access_policies      = null
    enforcement_acknowledged         = null
    timeouts                         = null
  }

  assert {
    condition     = length(azuread_conditional_access_policy.this) + length(azuread_named_location.this) + length(azuread_authentication_strength_policy.this) == 0
    error_message = "null for every input should be the same as leaving them out."
  }
}

run "a_policy_with_the_fewest_inputs" {
  command = plan

  variables {
    timeouts = null

    conditional_access_policies = {
      "left out" = { conditions = var.everybody, grant_controls = var.mfa }

      "null" = {
        display_name     = null
        state            = null
        conditions       = merge(var.everybody, { client_app_types = null, user_risk_levels = null, locations = null })
        grant_controls   = merge(var.mfa, { operator = null, terms_of_use = null })
        session_controls = null
      }
    }
  }

  assert {
    condition     = alltrue([for policy in azuread_conditional_access_policy.this : policy.state == "enabledForReportingButNotEnforced"])
    error_message = "A policy should start in report-only."
  }

  assert {
    condition     = alltrue([for key, policy in azuread_conditional_access_policy.this : policy.display_name == key])
    error_message = "The key should be the display name."
  }

  # Compared as a whole, so that a condition nobody asked for shows.
  assert {
    condition = alltrue([
      for policy in azuread_conditional_access_policy.this : jsonencode({
        for name, value in policy.conditions[0] : name => value if name != "insider_risk_levels"
        }) == jsonencode({
        client_app_types                     = ["all"]
        sign_in_risk_levels                  = []
        user_risk_levels                     = []
        service_principal_risk_levels        = []
        authentication_flow_transfer_methods = []
        applications                         = [{ included_applications = ["All"], included_user_actions = null, excluded_applications = [], filter = [] }]
        platforms                            = []
        locations                            = []
        devices                              = []
        client_applications                  = []

        users = [{
          included_users                    = ["All"]
          included_groups                   = []
          included_roles                    = []
          included_guests_or_external_users = []
          excluded_users                    = []
          excluded_groups                   = ["99999999-9999-9999-9999-999999999999"]
          excluded_roles                    = []
          excluded_guests_or_external_users = []
        }]
      })
    ])
    error_message = "A policy should have the conditions it was given, every kind of client, and nothing else."
  }

  assert {
    condition = alltrue([
      for policy in azuread_conditional_access_policy.this : length(policy.session_controls) == 0 && jsonencode(policy.grant_controls) == jsonencode([{
        operator                          = "OR"
        built_in_controls                 = ["mfa"]
        custom_authentication_factors     = []
        terms_of_use                      = []
        authentication_strength_policy_id = null
      }])
    ])
    error_message = "A policy should have the control it was given, with OR, and no session controls."
  }

  assert {
    condition     = output.report_only_policies == tolist(["left out", "null"]) && length(output.enforced_policies) + length(output.disabled_policies) == 0
    error_message = "Both policies should be in report_only_policies, and in no other list."
  }
}

# The policy in the README. Sent with every kind of client, it would block everybody.
run "block_of_legacy_authentication" {
  command = plan

  variables {
    conditional_access_policies = {
      "block-legacy-authentication" = {
        conditions     = merge(var.everybody, { client_app_types = ["exchangeActiveSync", "other"] })
        grant_controls = var.block
      }
    }
  }

  assert {
    condition = (
      azuread_conditional_access_policy.this["block-legacy-authentication"].conditions[0].client_app_types == tolist(["exchangeActiveSync", "other"])
      && azuread_conditional_access_policy.this["block-legacy-authentication"].grant_controls[0].built_in_controls == tolist(["block"])
      && azuread_conditional_access_policy.this["block-legacy-authentication"].conditions[0].users[0].excluded_groups == tolist(["99999999-9999-9999-9999-999999999999"])
    )
    error_message = "The policy should block the two old kinds of client alone, and nobody in the emergency access group."
  }
}

run "emergency_access_groups_in_every_policy_for_users" {
  command = plan

  variables {
    conditional_access_policies = {
      "report-only" = { conditions = var.everybody, grant_controls = var.mfa }
      "enabled"     = { state = "enabled", conditions = var.everybody, grant_controls = var.mfa }
      "disabled"    = { state = "disabled", conditions = var.everybody, grant_controls = var.mfa }

      "roles" = {
        conditions     = merge(var.everybody, { users = { included_roles = ["62e90394-69f5-4237-9190-012177145e10"] } })
        grant_controls = var.mfa
      }

      "guests" = {
        conditions = merge(var.everybody, {
          users = { included_guests_or_external_users = { guest_or_external_user_types = ["b2bCollaborationGuest"] } }
        })
        grant_controls = var.mfa
      }

      "user action" = {
        conditions     = merge(var.everybody, { applications = { included_user_actions = ["urn:user:registerdevice"] } })
        grant_controls = var.mfa
      }

      "session controls only" = { conditions = var.everybody, session_controls = { persistent_browser_mode = "never" } }
      "block"                 = { conditions = var.everybody, grant_controls = var.block }
    }

    enforcement_acknowledged = ["enabled", "block"]
  }

  assert {
    condition = alltrue([
      for policy in azuread_conditional_access_policy.this :
      policy.conditions[0].users[0].excluded_groups == tolist(["99999999-9999-9999-9999-999999999999"])
    ])
    error_message = "Every policy for users should exclude the emergency access group."
  }

  assert {
    condition     = alltrue([for groups in output.policy_excluded_groups : groups == tolist(["99999999-9999-9999-9999-999999999999"])])
    error_message = "policy_excluded_groups should show it."
  }

  assert {
    condition = (
      output.enforced_policies == tolist(["enabled"])
      && output.disabled_policies == tolist(["disabled"])
      && output.report_only_policies == tolist(["block", "guests", "report-only", "roles", "session controls only", "user action"])
    )
    error_message = "enforced_policies, disabled_policies and report_only_policies should go by state."
  }
}

run "no_emergency_access_groups_in_a_policy_for_workload_identities" {
  command = plan

  variables {
    conditional_access_policies = {
      "users" = { conditions = var.everybody, grant_controls = var.mfa }

      "workload" = {
        conditions = {
          applications        = { included_applications = ["All"] }
          users               = { included_users = ["None"], excluded_groups = ["11111111-1111-1111-1111-111111111111"] }
          client_applications = { included_service_principals = ["22222222-2222-2222-2222-222222222222"] }
        }
        grant_controls = { built_in_controls = ["block"] }
      }
    }
  }

  assert {
    condition = jsonencode(output.policy_excluded_groups) == jsonencode({
      "users"    = ["99999999-9999-9999-9999-999999999999"]
      "workload" = ["11111111-1111-1111-1111-111111111111"]
    })
    error_message = "The emergency access group should be in the policy for users alone."
  }

  assert {
    condition     = azuread_conditional_access_policy.this["workload"].conditions[0].users[0].excluded_groups == tolist(["11111111-1111-1111-1111-111111111111"])
    error_message = "The resource should say the same as the output."
  }
}

run "no_emergency_access_group_needed_without_a_policy_for_users" {
  command = plan

  variables {
    break_glass_group_object_ids = []

    conditional_access_policies = {
      "workload" = {
        conditions = {
          applications        = { included_applications = ["All"] }
          users               = { included_users = ["None"] }
          client_applications = { included_service_principals = ["22222222-2222-2222-2222-222222222222"] }
        }
        grant_controls = { built_in_controls = ["block"] }
      }
    }
  }

  assert {
    condition     = length(azuread_conditional_access_policy.this["workload"].conditions[0].users[0].excluded_groups) == 0
    error_message = "There should be nothing to exclude."
  }
}

run "emergency_access_groups_beside_the_policy_s_own" {
  command = plan

  variables {
    break_glass_group_object_ids = ["99999999-9999-9999-9999-99999999999A", "88888888-8888-8888-8888-888888888888"]

    conditional_access_policies = {
      "p" = {
        conditions = merge(var.everybody, {
          users = {
            included_users  = ["All"]
            excluded_groups = ["11111111-1111-1111-1111-111111111111", "99999999-9999-9999-9999-99999999999a"]
          }
        })
        grant_controls = var.mfa
      }
    }
  }

  assert {
    condition = azuread_conditional_access_policy.this["p"].conditions[0].users[0].excluded_groups == tolist([
      "11111111-1111-1111-1111-111111111111",
      "99999999-9999-9999-9999-99999999999a",
      "88888888-8888-8888-8888-888888888888",
    ])
    error_message = "The policy's own groups should stay, and a group in two spellings should go out once."
  }

  assert {
    condition     = output.break_glass_group_object_ids == tolist(["99999999-9999-9999-9999-99999999999A", "88888888-8888-8888-8888-888888888888"])
    error_message = "break_glass_group_object_ids should give back both groups."
  }
}

# Applied, because the ids are only known then. Each location and strength has its own.
run "keys_become_ids" {
  command = apply

  override_resource {
    target = azuread_named_location.this["office"]
    values = { object_id = "0ff1ce00-0000-0000-0000-000000000000" }
  }

  override_resource {
    target = azuread_named_location.this["countries"]
    values = { object_id = "c0c0c0c0-0000-0000-0000-000000000000" }
  }

  override_resource {
    target = azuread_authentication_strength_policy.this["Passkeys"]
    values = { id = "/policies/authenticationStrengthPolicies/dddddddd-0000-0000-0000-000000000000" }
  }

  variables {
    named_locations = {
      "office"    = { ip = { ip_ranges = ["203.0.113.0/24"], trusted = true } }
      "countries" = { country = { countries_and_regions = ["GB"] } }
    }

    authentication_strength_policies = {
      "Passkeys"           = { allowed_combinations = ["fido2"] }
      "Phishing resistant" = { allowed_combinations = ["fido2", "x509CertificateMultiFactor"] }
    }

    conditional_access_policies = {
      "all but the office" = {
        display_name = "MFA outside the office"

        conditions = merge(var.everybody, {
          locations = {
            included_locations     = ["All"]
            excluded_locations     = ["AllTrusted"]
            excluded_location_keys = ["office"]
          }
        })
        grant_controls = { authentication_strength_key = "Phishing resistant" }
      }

      "some countries" = {
        conditions     = merge(var.everybody, { locations = { included_location_keys = ["countries"] } })
        grant_controls = { authentication_strength_policy_id = "/policies/authenticationStrengthPolicies/cccccccc-0000-0000-0000-000000000000" }
      }

      "by key and by id" = {
        conditions = merge(var.everybody, {
          locations = {
            included_locations     = ["c0c0c0c0-0000-0000-0000-000000000000"]
            included_location_keys = ["countries"]
            excluded_locations     = ["0ff1ce00-0000-0000-0000-000000000000"]
            excluded_location_keys = ["office"]
          }
        })
        grant_controls = { authentication_strength_key = "Passkeys" }
      }
    }
  }

  assert {
    condition = jsonencode({ for key, policy in azuread_conditional_access_policy.this : key => policy.conditions[0].locations[0] }) == jsonencode({
      "all but the office" = { included_locations = ["All"], excluded_locations = ["AllTrusted", "0ff1ce00-0000-0000-0000-000000000000"] }
      "some countries"     = { included_locations = ["c0c0c0c0-0000-0000-0000-000000000000"], excluded_locations = [] }
      "by key and by id"   = { included_locations = ["c0c0c0c0-0000-0000-0000-000000000000"], excluded_locations = ["0ff1ce00-0000-0000-0000-000000000000"] }
    })
    error_message = "A key should become the id of the location, next to the locations given as they are, and an id that is there twice should go out once."
  }

  assert {
    condition = (
      azuread_conditional_access_policy.this["all but the office"].grant_controls[0].authentication_strength_policy_id == "/policies/authenticationStrengthPolicies/bbbbbbbb-0000-0000-0000-000000000000"
      && azuread_conditional_access_policy.this["by key and by id"].grant_controls[0].authentication_strength_policy_id == "/policies/authenticationStrengthPolicies/dddddddd-0000-0000-0000-000000000000"
      && azuread_conditional_access_policy.this["some countries"].grant_controls[0].authentication_strength_policy_id == "/policies/authenticationStrengthPolicies/cccccccc-0000-0000-0000-000000000000"
    )
    error_message = "A strength should come from its key, or from an id as it is given."
  }

  assert {
    condition = (
      jsonencode(output.named_location_ids) == jsonencode({ "countries" = "c0c0c0c0-0000-0000-0000-000000000000", "office" = "0ff1ce00-0000-0000-0000-000000000000" })
      && output.authentication_strength_policy_ids["Phishing resistant"] == "/policies/authenticationStrengthPolicies/bbbbbbbb-0000-0000-0000-000000000000"
      && output.conditional_access_policy_ids["all but the office"] == azuread_conditional_access_policy.this["all but the office"].object_id
    )
    error_message = "The id outputs should give the ids by key."
  }

  assert {
    condition = (
      output.named_locations["office"].display_name == "office"
      && output.authentication_strength_policies["Phishing resistant"].display_name == "Phishing resistant"
      && output.conditional_access_policies["some countries"].display_name == "some countries"
    )
    error_message = "The object outputs should give the resources by key."
  }

  assert {
    condition     = output.trusted_named_locations == tolist(["office"])
    error_message = "trusted_named_locations should have the trusted location and nothing else."
  }
}

# Entra ID keeps a nested setting that an update leaves out. The next two runs share a state: the first makes
# the policies, the second takes one thing out of each.
run "policies_as_they_were" {
  command = apply

  variables {
    conditional_access_policies = {
      "new: application filter"  = { conditions = merge(var.everybody, { applications = { included_applications = ["All"], filter = { mode = "exclude", rule = "x" } } }), grant_controls = var.mfa }
      "new: insider risk"        = { conditions = merge(var.everybody, { insider_risk_levels = "elevated", user_risk_levels = ["high"] }), grant_controls = var.mfa }
      "new: strength to mfa"     = { conditions = var.everybody, grant_controls = { authentication_strength_policy_id = "/policies/authenticationStrengthPolicies/cccccccc-0000-0000-0000-000000000000" } }
      "new: persistent browser"  = { conditions = var.everybody, session_controls = { persistent_browser_mode = "always", sign_in_frequency_interval = "everyTime" } }
      "new: sign-in frequency"   = { conditions = var.everybody, session_controls = { persistent_browser_mode = "never", sign_in_frequency = 4, sign_in_frequency_period = "hours" } }
      "new: every time"          = { conditions = var.everybody, session_controls = { persistent_browser_mode = "never", sign_in_frequency_interval = "everyTime" } }
      "new: kind of sign-in"     = { conditions = var.everybody, session_controls = { sign_in_frequency = 4, sign_in_frequency_period = "hours", sign_in_frequency_authentication_type = "secondaryAuthentication" } }
      "new: workload identities" = { conditions = { applications = { included_applications = ["All"] }, users = { included_users = ["None"] }, client_applications = { included_service_principals = ["22222222-2222-2222-2222-222222222222"] } }, grant_controls = var.block }

      "same: every time to hours"  = { conditions = var.everybody, session_controls = { sign_in_frequency_interval = "everyTime" } }
      "same: strength to strength" = { conditions = var.everybody, grant_controls = { authentication_strength_policy_id = "/policies/authenticationStrengthPolicies/cccccccc-0000-0000-0000-000000000000" } }
      "same: other changes"        = { conditions = merge(var.everybody, { platforms = { included_platforms = ["linux"] } }), grant_controls = var.mfa }
    }
  }
}

run "a_policy_that_loses_a_setting_is_made_again" {
  command = apply

  variables {
    conditional_access_policies = {
      "new: application filter"  = { conditions = var.everybody, grant_controls = var.mfa }
      "new: insider risk"        = { conditions = merge(var.everybody, { user_risk_levels = ["high"] }), grant_controls = var.mfa }
      "new: strength to mfa"     = { conditions = var.everybody, grant_controls = var.mfa }
      "new: persistent browser"  = { conditions = var.everybody, session_controls = { sign_in_frequency_interval = "everyTime" } }
      "new: sign-in frequency"   = { conditions = var.everybody, session_controls = { persistent_browser_mode = "never" } }
      "new: every time"          = { conditions = var.everybody, session_controls = { persistent_browser_mode = "never" } }
      "new: kind of sign-in"     = { conditions = var.everybody, session_controls = { sign_in_frequency = 4, sign_in_frequency_period = "hours" } }
      "new: workload identities" = { conditions = var.everybody, grant_controls = var.mfa }

      "same: every time to hours"  = { conditions = var.everybody, session_controls = { sign_in_frequency = 4, sign_in_frequency_period = "hours" } }
      "same: strength to strength" = { conditions = var.everybody, grant_controls = { authentication_strength_policy_id = "/policies/authenticationStrengthPolicies/dddddddd-0000-0000-0000-000000000000" } }
      "same: other changes"        = { state = "disabled", conditions = merge(var.everybody, { sign_in_risk_levels = ["high"] }), grant_controls = var.mfa }
    }
  }

  assert {
    condition = alltrue([
      for key, id in output.conditional_access_policy_ids : (id == run.policies_as_they_were.conditional_access_policy_ids[key]) == startswith(key, "same: ")
    ])
    error_message = "A policy whose key starts with new should have been made again, and one whose key starts with same changed in place."
  }

  assert {
    condition     = azuread_conditional_access_policy.this["same: every time to hours"].session_controls[0].sign_in_frequency_interval == "timeBased"
    error_message = "A frequency in hours should say timeBased, or the provider keeps everyTime and refuses the plan."
  }

  assert {
    condition     = azuread_conditional_access_policy.this["new: persistent browser"].session_controls[0].sign_in_frequency_interval == "everyTime"
    error_message = "everyTime should go out as given."
  }
}

# Every argument once, compared as a whole, so that one that is not sent shows.
run "everything_a_policy_can_say" {
  command = plan

  variables {
    conditional_access_policies = {
      "everything" = {
        display_name = "A display name"
        state        = "enabled"

        conditions = {
          client_app_types                     = ["browser"]
          sign_in_risk_levels                  = ["high"]
          user_risk_levels                     = ["medium"]
          service_principal_risk_levels        = ["low"]
          insider_risk_levels                  = "elevated"
          authentication_flow_transfer_methods = ["deviceCodeFlow"]

          applications = {
            included_applications = ["All"]
            excluded_applications = ["Office365"]
            filter                = { mode = "exclude", rule = "applications" }
          }

          users = {
            included_groups = ["11111111-0000-0000-0000-000000000000"]
            included_roles  = ["22222222-0000-0000-0000-000000000000"]
            excluded_users  = ["33333333-0000-0000-0000-000000000000"]
            excluded_groups = ["44444444-0000-0000-0000-000000000000"]
            excluded_roles  = ["55555555-0000-0000-0000-000000000000"]

            included_guests_or_external_users = {
              guest_or_external_user_types = ["b2bCollaborationGuest", "serviceProvider"]
              external_tenants             = { membership_kind = "all" }
            }

            excluded_guests_or_external_users = {
              guest_or_external_user_types = ["serviceProvider"]
              external_tenants             = { membership_kind = "enumerated", members = ["66666666-0000-0000-0000-000000000000"] }
            }
          }

          platforms = { included_platforms = ["all"], excluded_platforms = ["linux"] }
          locations = { included_locations = ["All"], excluded_locations = ["AllTrusted"] }
          devices   = { filter = { mode = "include", rule = "devices" } }
        }

        grant_controls = {
          operator                          = "AND"
          built_in_controls                 = ["compliantDevice"]
          custom_authentication_factors     = ["a factor"]
          terms_of_use                      = ["77777777-0000-0000-0000-000000000000"]
          authentication_strength_policy_id = "/policies/authenticationStrengthPolicies/cccccccc-0000-0000-0000-000000000000"
        }

        session_controls = {
          application_enforced_restrictions_enabled = true
          cloud_app_security_policy                 = "monitorOnly"
          disable_resilience_defaults               = true
          persistent_browser_mode                   = "never"
          sign_in_frequency                         = 4
          sign_in_frequency_authentication_type     = "secondaryAuthentication"
          sign_in_frequency_interval                = "timeBased"
          sign_in_frequency_period                  = "hours"
        }
      }
    }

    enforcement_acknowledged = ["everything"]
  }

  assert {
    condition     = azuread_conditional_access_policy.this["everything"].display_name == "A display name" && azuread_conditional_access_policy.this["everything"].state == "enabled"
    error_message = "display_name and state should go out as given."
  }

  assert {
    condition = jsonencode(azuread_conditional_access_policy.this["everything"].conditions) == jsonencode([{
      client_app_types                     = ["browser"]
      sign_in_risk_levels                  = ["high"]
      user_risk_levels                     = ["medium"]
      service_principal_risk_levels        = ["low"]
      insider_risk_levels                  = "elevated"
      authentication_flow_transfer_methods = ["deviceCodeFlow"]

      applications = [{
        included_applications = ["All"]
        included_user_actions = null
        excluded_applications = ["Office365"]
        filter                = [{ mode = "exclude", rule = "applications" }]
      }]

      users = [{
        included_users  = []
        included_groups = ["11111111-0000-0000-0000-000000000000"]
        included_roles  = ["22222222-0000-0000-0000-000000000000"]
        excluded_users  = ["33333333-0000-0000-0000-000000000000"]
        excluded_groups = ["44444444-0000-0000-0000-000000000000", "99999999-9999-9999-9999-999999999999"]
        excluded_roles  = ["55555555-0000-0000-0000-000000000000"]

        included_guests_or_external_users = [{
          guest_or_external_user_types = ["b2bCollaborationGuest", "serviceProvider"]
          external_tenants             = [{ membership_kind = "all", members = [] }]
        }]

        excluded_guests_or_external_users = [{
          guest_or_external_user_types = ["serviceProvider"]
          external_tenants             = [{ membership_kind = "enumerated", members = ["66666666-0000-0000-0000-000000000000"] }]
        }]
      }]

      platforms           = [{ included_platforms = ["all"], excluded_platforms = ["linux"] }]
      locations           = [{ included_locations = ["All"], excluded_locations = ["AllTrusted"] }]
      devices             = [{ filter = [{ mode = "include", rule = "devices" }] }]
      client_applications = []
    }])
    error_message = "Every condition should go out as given."
  }

  assert {
    condition = jsonencode(azuread_conditional_access_policy.this["everything"].grant_controls) == jsonencode([{
      operator                          = "AND"
      built_in_controls                 = ["compliantDevice"]
      custom_authentication_factors     = ["a factor"]
      terms_of_use                      = ["77777777-0000-0000-0000-000000000000"]
      authentication_strength_policy_id = "/policies/authenticationStrengthPolicies/cccccccc-0000-0000-0000-000000000000"
    }])
    error_message = "Every grant control should go out as given."
  }

  assert {
    condition = jsonencode(azuread_conditional_access_policy.this["everything"].session_controls) == jsonencode([{
      application_enforced_restrictions_enabled = true
      cloud_app_security_policy                 = "monitorOnly"
      disable_resilience_defaults               = true
      persistent_browser_mode                   = "never"
      sign_in_frequency                         = 4
      sign_in_frequency_authentication_type     = "secondaryAuthentication"
      sign_in_frequency_interval                = "timeBased"
      sign_in_frequency_period                  = "hours"
    }])
    error_message = "Every session control should go out as given."
  }
}

# What the policy above cannot say at the same time.
run "the_other_conditions" {
  command = plan

  variables {
    conditional_access_policies = {
      "user action" = {
        conditions     = merge(var.everybody, { applications = { included_user_actions = ["urn:user:registerdevice"] } })
        grant_controls = var.mfa
      }

      "application filter" = {
        conditions     = merge(var.everybody, { applications = { filter = { mode = "include", rule = "applications" } } })
        grant_controls = var.mfa
      }

      "guests and devices" = {
        conditions = merge(var.everybody, {
          devices = { filter = { mode = "exclude", rule = "devices" } }
          users = {
            included_guests_or_external_users = {
              guest_or_external_user_types = ["serviceProvider"]
              external_tenants             = { membership_kind = "enumerated", members = ["11111111-0000-0000-0000-000000000000"] }
            }
            excluded_guests_or_external_users = {
              guest_or_external_user_types = ["internalGuest"]
            }
          }
        })
        grant_controls = var.mfa
      }

      "workload" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["None"] }
          client_applications = {
            included_service_principals = ["11111111-0000-0000-0000-000000000000"]
            excluded_service_principals = ["22222222-0000-0000-0000-000000000000"]
            filter                      = { mode = "exclude", rule = "service principals" }
          }
        }
        grant_controls = { built_in_controls = ["block"] }
      }

      "workload filter" = {
        conditions = {
          applications        = { included_applications = ["All"] }
          users               = { included_users = ["None"] }
          client_applications = { filter = { mode = "include", rule = "service principals" } }
        }
        grant_controls = { built_in_controls = ["block"] }
      }
    }
  }

  assert {
    condition     = jsonencode(azuread_conditional_access_policy.this["user action"].conditions[0].applications) == jsonencode([{ included_applications = null, included_user_actions = ["urn:user:registerdevice"], excluded_applications = [], filter = [] }])
    error_message = "A policy on a user action should send no included_applications, not even an empty list, or the provider refuses it."
  }

  assert {
    condition     = jsonencode(azuread_conditional_access_policy.this["application filter"].conditions[0].applications) == jsonencode([{ included_applications = [], included_user_actions = null, excluded_applications = [], filter = [{ mode = "include", rule = "applications" }] }])
    error_message = "A policy with an application filter alone should send an empty included_applications next to the filter."
  }

  assert {
    condition = (
      jsonencode(azuread_conditional_access_policy.this["guests and devices"].conditions[0].users[0].included_guests_or_external_users) == jsonencode([{
        guest_or_external_user_types = ["serviceProvider"]
        external_tenants             = [{ membership_kind = "enumerated", members = ["11111111-0000-0000-0000-000000000000"] }]
      }])
      && jsonencode(azuread_conditional_access_policy.this["guests and devices"].conditions[0].users[0].excluded_guests_or_external_users) == jsonencode([{
        guest_or_external_user_types = ["internalGuest"]
        external_tenants             = [{ membership_kind = "all", members = [] }]
      }])
      && azuread_conditional_access_policy.this["guests and devices"].conditions[0].devices[0].filter[0].mode == "exclude"
    )
    error_message = "Guests of some organisations, and a device filter that excludes, should go out as given. Without external_tenants, guests of every organisation are meant."
  }

  assert {
    condition = jsonencode([
      for key in ["workload", "workload filter"] : azuread_conditional_access_policy.this[key].conditions[0].client_applications[0]
      ]) == jsonencode([
      { included_service_principals = ["11111111-0000-0000-0000-000000000000"], excluded_service_principals = ["22222222-0000-0000-0000-000000000000"], filter = [{ mode = "exclude", rule = "service principals" }] },
      { included_service_principals = [], excluded_service_principals = [], filter = [{ mode = "include", rule = "service principals" }] },
    ])
    error_message = "client_applications should go out as given."
  }
}

run "locations_and_strengths" {
  command = plan

  variables {
    named_locations = {
      "ranges"           = { ip = { ip_ranges = ["203.0.113.0/24", "2001:db8::/32", "203.0.113.0/24"] } }
      "trusted"          = { ip = { ip_ranges = ["198.51.100.0/24"], trusted = true } }
      "countries"        = { country = { countries_and_regions = ["GB", "IE", "GB"] } }
      "countries by GPS" = { country = { countries_and_regions = ["GB"], country_lookup_method = "authenticatorAppGps", include_unknown_countries_and_regions = true } }
    }

    authentication_strength_policies = {
      "Phishing resistant" = { allowed_combinations = ["fido2", "x509CertificateMultiFactor"], description = "What it is for." }
    }

    timeouts = { create = "1m", delete = "2m", read = "3m", update = "4m" }

    conditional_access_policies = {
      "p" = { conditions = var.everybody, grant_controls = var.mfa }
    }
  }

  assert {
    condition = jsonencode({ for name, location in azuread_named_location.this : name => { ip = location.ip, country = location.country } if name == location.display_name }) == jsonencode({
      "ranges"           = { ip = [{ ip_ranges = ["203.0.113.0/24", "2001:db8::/32"], trusted = false }], country = [] }
      "trusted"          = { ip = [{ ip_ranges = ["198.51.100.0/24"], trusted = true }], country = [] }
      "countries"        = { ip = [], country = [{ countries_and_regions = ["GB", "IE"], country_lookup_method = "clientIpAddress", include_unknown_countries_and_regions = false }] }
      "countries by GPS" = { ip = [], country = [{ countries_and_regions = ["GB"], country_lookup_method = "authenticatorAppGps", include_unknown_countries_and_regions = true }] }
    })
    error_message = "Every location should go out as given, under its key, with each range and country once, and be trusted only when it says so."
  }

  assert {
    condition = (
      azuread_authentication_strength_policy.this["Phishing resistant"].display_name == "Phishing resistant"
      && azuread_authentication_strength_policy.this["Phishing resistant"].description == "What it is for."
      && azuread_authentication_strength_policy.this["Phishing resistant"].allowed_combinations == toset(["fido2", "x509CertificateMultiFactor"])
    )
    error_message = "The strength should go out as given, under its key."
  }

  assert {
    condition = alltrue([
      for resource in concat(values(azuread_named_location.this), values(azuread_authentication_strength_policy.this), values(azuread_conditional_access_policy.this)) :
      jsonencode(resource.timeouts) == jsonencode(var.timeouts)
    ])
    error_message = "Every resource should have the timeouts."
  }
}
