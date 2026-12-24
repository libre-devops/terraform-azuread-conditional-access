# Plan-time tests for the module. The azuread provider is mocked, so no credentials and no tenant
# calls are needed:
#   terraform init -backend=false && terraform test
#
# Shaped mock ids: the module resolves named location and authentication strength KEYS to the object
# ids of resources it created, and those are computed. Giving them GUID-shaped values lets the
# resolution be asserted on rather than guessed at.
mock_provider "azuread" {
  mock_resource "azuread_named_location" {
    defaults = {
      object_id = "aaaaaaaa-1111-2222-3333-444444444444"
    }
  }

  # Not a bare GUID: the conditional access resource parses this id as a segmented path and rejects
  # anything that is not /policies/authenticationStrengthPolicies/<id>.
  mock_resource "azuread_authentication_strength_policy" {
    defaults = {
      id = "/policies/authenticationStrengthPolicies/bbbbbbbb-1111-2222-3333-444444444444"
    }
  }
}

variables {
  break_glass_group_object_ids = ["99999999-9999-9999-9999-999999999999"]
}

# ---------------------------------------------------------------------------------------------
# Defaults and the safety rail.
# ---------------------------------------------------------------------------------------------
run "bare_call_creates_nothing" {
  command = plan

  assert {
    condition     = length(azuread_conditional_access_policy.this) == 0
    error_message = "A bare call should create no policies."
  }

  assert {
    condition     = length(azuread_named_location.this) == 0
    error_message = "A bare call should create no named locations."
  }
}

run "policies_require_a_break_glass_group" {
  command = plan

  variables {
    break_glass_group_object_ids = []

    conditional_access_policies = {
      "require-mfa" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["mfa"] }
      }
    }
  }

  expect_failures = [var.conditional_access_policies]
}

run "rejects_a_break_glass_group_that_is_not_a_guid" {
  command = plan

  variables {
    break_glass_group_object_ids = ["Break Glass Accounts"]
  }

  expect_failures = [var.break_glass_group_object_ids]
}

run "state_defaults_to_report_only" {
  command = plan

  variables {
    conditional_access_policies = {
      "require-mfa" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["mfa"] }
      }
    }
  }

  assert {
    condition     = azuread_conditional_access_policy.this["require-mfa"].state == "enabledForReportingButNotEnforced"
    error_message = "A new policy must default to report-only. Conditional access is the one thing in a tenant that can deny everybody access to everything, so enforcement has to be the deliberate act."
  }

  assert {
    condition     = azuread_conditional_access_policy.this["require-mfa"].display_name == "require-mfa"
    error_message = "display_name should default to the map key."
  }

  assert {
    condition     = output.report_only_policies == tolist(["require-mfa"])
    error_message = "report_only_policies should list the policy."
  }

  assert {
    condition     = length(output.enforced_policies) == 0
    error_message = "Nothing should be enforced by default."
  }
}

# ---------------------------------------------------------------------------------------------
# The break-glass injection. This is the reason the module exists.
# ---------------------------------------------------------------------------------------------
run "break_glass_groups_are_injected_into_every_policy" {
  command = plan

  variables {
    conditional_access_policies = {
      "block-legacy-auth" = {
        conditions = {
          client_app_types = ["exchangeActiveSync", "other"]
          applications     = { included_applications = ["All"] }
          users            = { included_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["block"] }
      }

      "require-mfa-admins" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_roles = ["62e90394-69f5-4237-9190-012177145e10"] }
        }
        grant_controls = { built_in_controls = ["mfa"] }
      }
    }
  }

  assert {
    condition     = contains(azuread_conditional_access_policy.this["block-legacy-auth"].conditions[0].users[0].excluded_groups, "99999999-9999-9999-9999-999999999999")
    error_message = "Every policy must exclude the break-glass groups, including one that declared no exclusions of its own."
  }

  assert {
    condition     = contains(azuread_conditional_access_policy.this["require-mfa-admins"].conditions[0].users[0].excluded_groups, "99999999-9999-9999-9999-999999999999")
    error_message = "The break-glass exclusion must reach every policy, not only the first."
  }

  assert {
    condition     = output.policy_excluded_groups["block-legacy-auth"] == tolist(["99999999-9999-9999-9999-999999999999"])
    error_message = "policy_excluded_groups should report the effective exclusions after injection."
  }
}

run "break_glass_is_appended_to_existing_exclusions_and_deduplicated" {
  command = plan

  variables {
    break_glass_group_object_ids = [
      "99999999-9999-9999-9999-999999999999",
      "88888888-8888-8888-8888-888888888888",
    ]

    conditional_access_policies = {
      "require-mfa" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users = {
            included_users = ["All"]

            # One of these is already a break-glass group, so the merge must not duplicate it.
            excluded_groups = [
              "11111111-1111-1111-1111-111111111111",
              "99999999-9999-9999-9999-999999999999",
            ]
          }
        }
        grant_controls = { built_in_controls = ["mfa"] }
      }
    }
  }

  assert {
    condition = output.policy_excluded_groups["require-mfa"] == tolist([
      "11111111-1111-1111-1111-111111111111",
      "88888888-8888-8888-8888-888888888888",
      "99999999-9999-9999-9999-999999999999",
    ])
    error_message = "The policy's own exclusions must survive, the break-glass groups must be added, and a group named in both must appear once."
  }
}

# ---------------------------------------------------------------------------------------------
# Composition. Both of these resolve computed ids, so they apply rather than plan; the provider is
# mocked, so the apply stays offline.
# ---------------------------------------------------------------------------------------------
run "authentication_strength_key_resolves_to_the_created_policy" {
  command = apply

  variables {
    authentication_strength_policies = {
      "Phishing resistant" = {
        allowed_combinations = ["fido2", "windowsHelloForBusiness", "x509CertificateMultiFactor"]
        description          = "Phishing-resistant methods only."
      }
    }

    conditional_access_policies = {
      "require-phishing-resistant-admins" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_roles = ["62e90394-69f5-4237-9190-012177145e10"] }
        }

        grant_controls = {
          authentication_strength_key = "Phishing resistant"
        }
      }
    }
  }

  assert {
    condition     = azuread_conditional_access_policy.this["require-phishing-resistant-admins"].grant_controls[0].authentication_strength_policy_id == azuread_authentication_strength_policy.this["Phishing resistant"].id
    error_message = "An authentication_strength_key should resolve to the id of the strength policy this module created, which is what orders the two correctly."
  }
}

run "named_location_keys_resolve_and_merge_with_literals" {
  command = apply

  variables {
    named_locations = {
      "UK offices" = {
        ip = {
          ip_ranges = ["203.0.113.0/24"]
          trusted   = true
        }
      }
    }

    conditional_access_policies = {
      # Require MFA everywhere except from the office ranges. Deliberately not a block policy: the
      # test is about location key resolution, and a block-everything-except-a-location policy is
      # the classic way to lock yourself out, which the tenant-wide block check rightly flags.
      "require-mfa-outside-uk" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }

          locations = {
            included_locations     = ["All"]
            excluded_location_keys = ["UK offices"]
          }
        }
        grant_controls = { built_in_controls = ["mfa"] }
      }
    }
  }

  assert {
    condition     = azuread_conditional_access_policy.this["require-mfa-outside-uk"].conditions[0].locations[0].included_locations == tolist(["All"])
    error_message = "A literal included location should pass through untouched."
  }

  assert {
    condition     = azuread_conditional_access_policy.this["require-mfa-outside-uk"].conditions[0].locations[0].excluded_locations == tolist([azuread_named_location.this["UK offices"].object_id])
    error_message = "An excluded_location_keys entry should resolve to the object id of the named location this module created."
  }

  assert {
    condition     = output.trusted_named_locations == tolist(["UK offices"])
    error_message = "trusted_named_locations should report the trusted location, because a trusted location is a bypass."
  }
}

run "rejects_an_authentication_strength_key_that_does_not_exist" {
  command = plan

  variables {
    conditional_access_policies = {
      "orphan" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }
        }
        grant_controls = { authentication_strength_key = "No such strength" }
      }
    }
  }

  expect_failures = [var.conditional_access_policies]
}

run "rejects_a_location_key_that_does_not_exist" {
  command = plan

  variables {
    conditional_access_policies = {
      "orphan-location" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }
          locations    = { included_location_keys = ["No such location"] }
        }
        grant_controls = { built_in_controls = ["mfa"] }
      }
    }
  }

  expect_failures = [var.conditional_access_policies]
}

# ---------------------------------------------------------------------------------------------
# Shape rules the API enforces and the provider does not.
# ---------------------------------------------------------------------------------------------
run "rejects_block_combined_with_another_control" {
  command = plan

  variables {
    conditional_access_policies = {
      "contradictory" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["block", "mfa"] }
      }
    }
  }

  expect_failures = [var.conditional_access_policies]
}

run "rejects_applications_and_user_actions_together" {
  command = plan

  variables {
    conditional_access_policies = {
      "both" = {
        conditions = {
          applications = {
            included_applications = ["All"]
            included_user_actions = ["urn:user:registersecurityinfo"]
          }
          users = { included_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["mfa"] }
      }
    }
  }

  expect_failures = [var.conditional_access_policies]
}

run "rejects_a_policy_that_includes_nobody" {
  command = plan

  variables {
    conditional_access_policies = {
      "nobody" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { excluded_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["mfa"] }
      }
    }
  }

  expect_failures = [var.conditional_access_policies]
}

run "rejects_a_policy_with_no_controls" {
  command = plan

  variables {
    conditional_access_policies = {
      "inert" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }
        }
      }
    }
  }

  expect_failures = [var.conditional_access_policies]
}

run "rejects_an_unknown_state" {
  command = plan

  variables {
    conditional_access_policies = {
      "wrong-state" = {
        state = "reportOnly"

        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["mfa"] }
      }
    }
  }

  expect_failures = [var.conditional_access_policies]
}

run "rejects_an_unknown_built_in_control" {
  command = plan

  variables {
    conditional_access_policies = {
      "typo" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["requireMfa"] }
      }
    }
  }

  expect_failures = [var.conditional_access_policies]
}

# ---------------------------------------------------------------------------------------------
# Named locations.
# ---------------------------------------------------------------------------------------------
run "named_location_needs_exactly_one_kind" {
  command = plan

  variables {
    named_locations = {
      "Confused" = {
        ip      = { ip_ranges = ["203.0.113.0/24"] }
        country = { countries_and_regions = ["GB"] }
      }
    }
  }

  expect_failures = [var.named_locations]
}

run "rejects_a_country_code_that_is_not_iso_3166" {
  command = plan

  variables {
    named_locations = {
      "Bad country" = {
        country = { countries_and_regions = ["United Kingdom"] }
      }
    }
  }

  expect_failures = [var.named_locations]
}

run "country_named_location_builds" {
  command = plan

  variables {
    named_locations = {
      "Permitted countries" = {
        country = {
          countries_and_regions                 = ["GB", "IE"]
          include_unknown_countries_and_regions = true
        }
      }
    }
  }

  assert {
    condition     = azuread_named_location.this["Permitted countries"].country[0].countries_and_regions == tolist(["GB", "IE"])
    error_message = "Country codes should pass through."
  }

  assert {
    condition     = azuread_named_location.this["Permitted countries"].country[0].country_lookup_method == "clientIpAddress"
    error_message = "country_lookup_method should default to clientIpAddress."
  }

  assert {
    condition     = length(output.trusted_named_locations) == 0
    error_message = "A country location cannot be trusted, so it should not appear in trusted_named_locations."
  }
}

# ---------------------------------------------------------------------------------------------
# Enforcement acknowledgement.
# ---------------------------------------------------------------------------------------------
run "acknowledged_enforcement_is_reported_without_warning" {
  command = plan

  variables {
    conditional_access_policies = {
      "block-legacy-auth" = {
        state = "enabled"

        conditions = {
          client_app_types = ["exchangeActiveSync", "other"]
          applications     = { included_applications = ["All"] }
          users            = { included_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["block"] }
      }
    }

    # Signed off, having been run in report-only first. Without this the check block fires, which is
    # the behaviour the module wants for an unreviewed move to enforcement.
    enforcement_acknowledged = ["block-legacy-auth"]
  }

  assert {
    condition     = output.enforced_policies == tolist(["block-legacy-auth"])
    error_message = "enforced_policies should list the enabled policy."
  }

  assert {
    condition     = length(output.report_only_policies) == 0
    error_message = "Nothing should remain in report-only here."
  }
}

# ---------------------------------------------------------------------------------------------
# The checks, which warn and never stop a run.
# ---------------------------------------------------------------------------------------------
run "warns_about_enforcement_nobody_acknowledged" {
  command = plan

  variables {
    conditional_access_policies = {
      "require-mfa" = {
        state = "enabled"

        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["mfa"] }
      }
    }
  }

  expect_failures = [check.enforcement_is_acknowledged]
}

run "warns_about_a_tenant_wide_block" {
  command = plan

  variables {
    conditional_access_policies = {
      "block-everything" = {
        conditions = {
          applications = { included_applications = ["All"] }
          users        = { included_users = ["All"] }
        }
        grant_controls = { built_in_controls = ["block"] }
      }
    }
  }

  expect_failures = [check.tenant_wide_block_is_intentional]
}

run "warns_about_a_broad_trusted_location" {
  command = plan

  variables {
    named_locations = {
      "everything private" = {
        ip = {
          ip_ranges = ["10.0.0.0/8"]
          trusted   = true
        }
      }
    }
  }

  expect_failures = [check.trusted_locations_are_narrow]
}

run "a_broad_location_that_is_not_trusted_does_not_warn" {
  command = plan

  variables {
    named_locations = {
      "everything private" = {
        ip = {
          ip_ranges = ["10.0.0.0/8"]
        }
      }
    }
  }

  assert {
    condition     = length(output.trusted_named_locations) == 0
    error_message = "A location should not be trusted unless the caller says so."
  }
}
