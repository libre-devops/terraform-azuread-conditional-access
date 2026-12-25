locals {
  policies = {
    for key, policy in var.conditional_access_policies : key => merge(policy, {
      display_name = coalesce(policy.display_name, key)

      # A group does not protect a workload identity, so only policies for users get the emergency access
      # groups. In lower case, so that a group named twice in different spellings is sent once.
      excluded_groups = distinct([
        for id in concat(
          policy.conditions.users.excluded_groups,
          policy.conditions.client_applications == null ? var.break_glass_group_object_ids : [],
        ) : lower(id)
      ])

      # A key becomes the object id of the location this module makes. Words such as All, and ids from
      # elsewhere, stay as they are.
      included_locations = policy.conditions.locations == null ? [] : distinct(concat(
        policy.conditions.locations.included_locations,
        [for k in policy.conditions.locations.included_location_keys : azuread_named_location.this[k].object_id],
      ))

      excluded_locations = policy.conditions.locations == null ? [] : distinct(concat(
        policy.conditions.locations.excluded_locations,
        [for k in policy.conditions.locations.excluded_location_keys : azuread_named_location.this[k].object_id],
      ))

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
      # Entra ID keeps a range once, and the provider then waits for the second one until it times out.
      ip_ranges = distinct(ip.value.ip_ranges)
      trusted   = ip.value.trusted
    }
  }

  dynamic "country" {
    for_each = each.value.country == null ? [] : [each.value.country]

    content {
      countries_and_regions                 = distinct(country.value.countries_and_regions)
      country_lookup_method                 = country.value.country_lookup_method
      include_unknown_countries_and_regions = country.value.include_unknown_countries_and_regions
    }
  }

  timeouts {
    create = var.timeouts.create
    delete = var.timeouts.delete
    read   = var.timeouts.read
    update = var.timeouts.update
  }

  # The policies move to a new location or strength before the old one goes. Entra ID does not delete a
  # strength that a policy uses, and no policy may point at a location that is gone.
  lifecycle {
    create_before_destroy = true
  }
}

resource "azuread_authentication_strength_policy" "this" {
  for_each = var.authentication_strength_policies

  display_name         = each.key
  description          = each.value.description
  allowed_combinations = each.value.allowed_combinations

  timeouts {
    create = var.timeouts.create
    delete = var.timeouts.delete
    read   = var.timeouts.read
    update = var.timeouts.update
  }

  lifecycle {
    create_before_destroy = true
  }
}

# Entra ID keeps these settings when an update leaves them out, and the provider cannot send them empty. So a
# policy that gains or loses one is made again: https://github.com/hashicorp/terraform-provider-azuread/issues/1995
resource "terraform_data" "policy_settings" {
  for_each = var.conditional_access_policies

  input = compact([
    each.value.conditions.applications.filter == null ? null : "application filter",
    each.value.conditions.client_applications == null ? null : "client_applications",
    each.value.conditions.insider_risk_levels == null ? null : "insider_risk_levels",
    try(coalesce(each.value.grant_controls.authentication_strength_key, each.value.grant_controls.authentication_strength_policy_id), null) == null ? null : "authentication strength",
    try(each.value.session_controls.persistent_browser_mode, null) == null ? null : "persistent_browser_mode",
    try(each.value.session_controls.sign_in_frequency, null) == null && try(each.value.session_controls.sign_in_frequency_interval, null) == null ? null : "sign_in_frequency",
    try(each.value.session_controls.sign_in_frequency_authentication_type, null) == null ? null : "sign_in_frequency_authentication_type",
  ])
}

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
      # The provider takes one of these two, and an empty list counts as given.
      included_applications = length(each.value.conditions.applications.included_user_actions) > 0 ? null : each.value.conditions.applications.included_applications
      included_user_actions = length(each.value.conditions.applications.included_user_actions) > 0 ? each.value.conditions.applications.included_user_actions : null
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

      excluded_users  = each.value.conditions.users.excluded_users
      excluded_groups = each.value.excluded_groups
      excluded_roles  = each.value.conditions.users.excluded_roles

      dynamic "included_guests_or_external_users" {
        for_each = each.value.conditions.users.included_guests_or_external_users == null ? [] : [each.value.conditions.users.included_guests_or_external_users]

        content {
          guest_or_external_user_types = included_guests_or_external_users.value.guest_or_external_user_types

          external_tenants {
            membership_kind = included_guests_or_external_users.value.external_tenants.membership_kind
            members         = included_guests_or_external_users.value.external_tenants.members
          }
        }
      }

      dynamic "excluded_guests_or_external_users" {
        for_each = each.value.conditions.users.excluded_guests_or_external_users == null ? [] : [each.value.conditions.users.excluded_guests_or_external_users]

        content {
          guest_or_external_user_types = excluded_guests_or_external_users.value.guest_or_external_user_types

          external_tenants {
            membership_kind = excluded_guests_or_external_users.value.external_tenants.membership_kind
            members         = excluded_guests_or_external_users.value.external_tenants.members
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
      operator                          = coalesce(grant_controls.value.operator, "OR")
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
      sign_in_frequency_period                  = session_controls.value.sign_in_frequency_period

      # Written out, because the provider keeps everyTime from the state when the interval is left out.
      sign_in_frequency_interval = (
        session_controls.value.sign_in_frequency_interval == null && session_controls.value.sign_in_frequency != null
        ? "timeBased"
        : session_controls.value.sign_in_frequency_interval
      )
    }
  }

  timeouts {
    create = var.timeouts.create
    delete = var.timeouts.delete
    read   = var.timeouts.read
    update = var.timeouts.update
  }

  # The new policy is there before the old one goes, so the tenant is never without it.
  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.policy_settings[each.key]]
  }
}
