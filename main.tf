locals {
  # The break-glass exclusion, merged into every policy. Appended to whatever the policy already
  # excludes rather than replacing it, and deduplicated so listing a break-glass group explicitly is
  # harmless.
  policies = {
    for key, policy in var.conditional_access_policies : key => merge(policy, {
      display_name = coalesce(policy.display_name, key)

      excluded_groups = distinct(concat(
        policy.conditions.users.excluded_groups,
        var.break_glass_group_object_ids,
      ))

      # Location conditions resolve their keys to the object ids of locations this module created,
      # and keep any literals (All, AllTrusted, or an id from elsewhere) alongside them.
      included_locations = policy.conditions.locations == null ? [] : distinct(concat(
        policy.conditions.locations.included_locations,
        [for k in policy.conditions.locations.included_location_keys : azuread_named_location.this[k].object_id],
      ))

      excluded_locations = policy.conditions.locations == null ? [] : distinct(concat(
        policy.conditions.locations.excluded_locations,
        [for k in policy.conditions.locations.excluded_location_keys : azuread_named_location.this[k].object_id],
      ))

      # Same idea for the authentication strength: a key resolves to the policy this module created,
      # which is what orders the two without a hand-maintained depends_on.
      authentication_strength_policy_id = policy.grant_controls == null ? null : (
        policy.grant_controls.authentication_strength_key == null
        ? policy.grant_controls.authentication_strength_policy_id
        : azuread_authentication_strength_policy.this[policy.grant_controls.authentication_strength_key].id
      )
    })
  }
}

resource "azuread_named_location" "this" {
  for_each = var.named_locations

  display_name = each.key

  dynamic "ip" {
    for_each = each.value.ip == null ? [] : [each.value.ip]

    content {
      ip_ranges = ip.value.ip_ranges
      trusted   = ip.value.trusted
    }
  }

  dynamic "country" {
    for_each = each.value.country == null ? [] : [each.value.country]

    content {
      countries_and_regions                 = country.value.countries_and_regions
      country_lookup_method                 = country.value.country_lookup_method
      include_unknown_countries_and_regions = country.value.include_unknown_countries_and_regions
    }
  }
}

resource "azuread_authentication_strength_policy" "this" {
  for_each = var.authentication_strength_policies

  display_name         = each.key
  description          = each.value.description
  allowed_combinations = each.value.allowed_combinations
}

# One policy per map entry. Note the provider's own warning: this API is limited to one request per
# second, so a large change set is slow rather than broken.
resource "azuread_conditional_access_policy" "this" {
  for_each = local.policies

  display_name = each.value.display_name
  state        = each.value.state

  conditions {
    client_app_types                     = each.value.conditions.client_app_types
    sign_in_risk_levels                  = each.value.conditions.sign_in_risk_levels
    user_risk_levels                     = each.value.conditions.user_risk_levels
    service_principal_risk_levels        = each.value.conditions.service_principal_risk_levels
    insider_risk_levels                  = each.value.conditions.insider_risk_levels
    authentication_flow_transfer_methods = each.value.conditions.authentication_flow_transfer_methods

    applications {
      included_applications = each.value.conditions.applications.included_applications
      included_user_actions = each.value.conditions.applications.included_user_actions
      excluded_applications = each.value.conditions.applications.excluded_applications

      dynamic "filter" {
        for_each = each.value.conditions.applications.filter == null ? [] : [each.value.conditions.applications.filter]

        content {
          mode = filter.value.mode
          rule = filter.value.rule
        }
      }
    }

    users {
      included_users  = each.value.conditions.users.included_users
      included_groups = each.value.conditions.users.included_groups
      included_roles  = each.value.conditions.users.included_roles

      excluded_users = each.value.conditions.users.excluded_users
      excluded_roles = each.value.conditions.users.excluded_roles

      # The break-glass groups are merged in here. See locals above.
      excluded_groups = each.value.excluded_groups

      dynamic "included_guests_or_external_users" {
        for_each = each.value.conditions.users.included_guests_or_external_users

        content {
          guest_or_external_user_types = included_guests_or_external_users.value.guest_or_external_user_types

          dynamic "external_tenants" {
            for_each = included_guests_or_external_users.value.external_tenants

            content {
              membership_kind = external_tenants.value.membership_kind
              members         = external_tenants.value.members
            }
          }
        }
      }

      dynamic "excluded_guests_or_external_users" {
        for_each = each.value.conditions.users.excluded_guests_or_external_users

        content {
          guest_or_external_user_types = excluded_guests_or_external_users.value.guest_or_external_user_types

          dynamic "external_tenants" {
            for_each = excluded_guests_or_external_users.value.external_tenants

            content {
              membership_kind = external_tenants.value.membership_kind
              members         = external_tenants.value.members
            }
          }
        }
      }
    }

    dynamic "platforms" {
      for_each = each.value.conditions.platforms == null ? [] : [each.value.conditions.platforms]

      content {
        included_platforms = platforms.value.included_platforms
        excluded_platforms = platforms.value.excluded_platforms
      }
    }

    dynamic "locations" {
      for_each = each.value.conditions.locations == null ? [] : [each.value.conditions.locations]

      content {
        included_locations = each.value.included_locations
        excluded_locations = each.value.excluded_locations
      }
    }

    dynamic "devices" {
      for_each = each.value.conditions.devices == null ? [] : [each.value.conditions.devices]

      content {
        filter {
          mode = devices.value.filter.mode
          rule = devices.value.filter.rule
        }
      }
    }

    dynamic "client_applications" {
      for_each = each.value.conditions.client_applications == null ? [] : [each.value.conditions.client_applications]

      content {
        included_service_principals = client_applications.value.included_service_principals
        excluded_service_principals = client_applications.value.excluded_service_principals

        dynamic "filter" {
          for_each = client_applications.value.filter == null ? [] : [client_applications.value.filter]

          content {
            mode = filter.value.mode
            rule = filter.value.rule
          }
        }
      }
    }
  }

  dynamic "grant_controls" {
    for_each = each.value.grant_controls == null ? [] : [each.value.grant_controls]

    content {
      operator                          = grant_controls.value.operator
      built_in_controls                 = grant_controls.value.built_in_controls
      custom_authentication_factors     = grant_controls.value.custom_authentication_factors
      terms_of_use                      = grant_controls.value.terms_of_use
      authentication_strength_policy_id = each.value.authentication_strength_policy_id
    }
  }

  dynamic "session_controls" {
    for_each = each.value.session_controls == null ? [] : [each.value.session_controls]

    content {
      application_enforced_restrictions_enabled = session_controls.value.application_enforced_restrictions_enabled
      cloud_app_security_policy                 = session_controls.value.cloud_app_security_policy
      disable_resilience_defaults               = session_controls.value.disable_resilience_defaults
      persistent_browser_mode                   = session_controls.value.persistent_browser_mode
      sign_in_frequency                         = session_controls.value.sign_in_frequency
      sign_in_frequency_authentication_type     = session_controls.value.sign_in_frequency_authentication_type
      sign_in_frequency_interval                = session_controls.value.sign_in_frequency_interval
      sign_in_frequency_period                  = session_controls.value.sign_in_frequency_period
    }
  }
}
