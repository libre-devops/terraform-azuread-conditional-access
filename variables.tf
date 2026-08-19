variable "break_glass_group_object_ids" {
  description = <<-EOT
    Object ids of the break-glass (emergency access) groups. The module appends these to the excluded
    groups of EVERY conditional access policy it creates.

    This is the whole reason to use a module for conditional access rather than writing the resources
    directly. A policy that blocks or demands MFA of every user, applied to every application, will
    lock every administrator out of the tenant including the one running Terraform, and the recovery
    is a support case. Microsoft's guidance is to keep two cloud-only emergency accounts excluded
    from every policy; injecting the exclusion here means it cannot be forgotten on the one policy
    that matters.

    The exclusion is added, never replaced: a policy may still list its own excluded_groups and both
    sets apply.

    Required whenever any policy is declared. Leave it empty only when the module is used for named
    locations or authentication strengths alone.
  EOT

  type    = list(string)
  default = []

  validation {
    condition     = alltrue([for id in var.break_glass_group_object_ids : can(regex("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", id))])
    error_message = "Each break_glass_group_object_ids entry must be a group object id (a GUID), not a display name."
  }
}

variable "named_locations" {
  description = <<-EOT
    Named locations, keyed by display name. Each is either an ip block or a country block, never
    both.

    trusted on an ip location is load bearing: a trusted location satisfies the "require MFA except
    from a trusted location" shape, so anything inside it bypasses that control. Keep trusted ranges
    small and specific. A check block warns when a trusted range is broader than a /16.

    Each CIDR prefix must be /8 or larger, which the API enforces.
  EOT

  type = map(object({
    ip = optional(object({
      ip_ranges = list(string)
      trusted   = optional(bool, false)
    }))

    country = optional(object({
      countries_and_regions                 = list(string)
      country_lookup_method                 = optional(string, "clientIpAddress")
      include_unknown_countries_and_regions = optional(bool, false)
    }))
  }))

  default = {}

  validation {
    condition = alltrue([
      for location in var.named_locations : (location.ip == null) != (location.country == null)
    ])
    error_message = "Each named location needs exactly one of ip or country, not both and not neither."
  }

  validation {
    condition = alltrue([
      for location in var.named_locations :
      location.country == null ? true : contains(["authenticatorAppGps", "clientIpAddress"], location.country.country_lookup_method)
    ])
    error_message = "named_locations country_lookup_method must be clientIpAddress or authenticatorAppGps."
  }

  validation {
    condition = alltrue([
      for location in var.named_locations :
      location.country == null ? true : alltrue([
        for code in location.country.countries_and_regions : can(regex("^[A-Z]{2}$", code))
      ])
    ])
    error_message = "named_locations countries_and_regions must be two-letter uppercase ISO 3166 codes."
  }

  validation {
    condition = alltrue([
      for location in var.named_locations :
      location.ip == null ? true : length(location.ip.ip_ranges) > 0
    ])
    error_message = "An ip named location needs at least one range."
  }
}

variable "authentication_strength_policies" {
  description = <<-EOT
    Custom authentication strength policies, keyed by display name. An authentication strength is a
    named set of acceptable authentication method combinations, which a policy's grant control can
    demand instead of the blunt built-in mfa control.

    Use it to require phishing-resistant methods (FIDO2, Windows Hello for Business, certificate
    based) rather than any second factor, which is what "require MFA" actually means and is why so
    many MFA policies survive an adversary-in-the-middle phish.

    A policy in var.conditional_access_policies references one of these by its key through
    grant_controls.authentication_strength_key, which is what wires the dependency without a
    hand-maintained depends_on.
  EOT

  type = map(object({
    allowed_combinations = set(string)
    description          = optional(string)
  }))

  default = {}

  validation {
    condition     = alltrue([for policy in var.authentication_strength_policies : length(policy.allowed_combinations) > 0])
    error_message = "Each authentication strength policy needs at least one allowed combination."
  }
}

variable "conditional_access_policies" {
  description = <<-EOT
    Conditional access policies, keyed by a handle that doubles as the display name unless
    display_name is set.

    state defaults to enabledForReportingButNotEnforced, NOT enabled. A conditional access policy is
    the one piece of configuration in a tenant that can deny everybody access to everything, so the
    safe state is the default and enforcement is the deliberate act. Run a policy in report-only,
    read the sign-in logs to see what it would have done, then enforce it.

    Moving a policy to enabled also wants its key naming in var.enforcement_acknowledged, otherwise a
    check block reports it. That records who decided to enforce, in the pull request that did it.

    Composition, so no id is copied by hand:
      - grant_controls.authentication_strength_key names a key in var.authentication_strength_policies.
      - conditions.locations.included_location_keys and excluded_location_keys name keys in
        var.named_locations. The raw included_locations and excluded_locations lists still take the
        literals All and AllTrusted, or object ids of locations this module does not manage.

    The break-glass groups are appended to conditions.users.excluded_groups automatically.
  EOT

  type = map(object({
    display_name = optional(string)
    state        = optional(string, "enabledForReportingButNotEnforced")

    conditions = object({
      client_app_types                     = optional(list(string), ["all"])
      sign_in_risk_levels                  = optional(list(string))
      user_risk_levels                     = optional(list(string))
      service_principal_risk_levels        = optional(list(string))
      insider_risk_levels                  = optional(string)
      authentication_flow_transfer_methods = optional(set(string))

      applications = object({
        included_applications = optional(list(string))
        included_user_actions = optional(list(string))
        excluded_applications = optional(list(string))

        filter = optional(object({
          mode = string
          rule = string
        }))
      })

      users = object({
        included_users  = optional(list(string))
        included_groups = optional(list(string))
        included_roles  = optional(list(string))

        excluded_users  = optional(list(string), [])
        excluded_groups = optional(list(string), [])
        excluded_roles  = optional(list(string), [])

        included_guests_or_external_users = optional(list(object({
          guest_or_external_user_types = list(string)

          external_tenants = optional(list(object({
            membership_kind = string
            members         = optional(list(string))
          })), [])
        })), [])

        excluded_guests_or_external_users = optional(list(object({
          guest_or_external_user_types = list(string)

          external_tenants = optional(list(object({
            membership_kind = string
            members         = optional(list(string))
          })), [])
        })), [])
      })

      platforms = optional(object({
        included_platforms = list(string)
        excluded_platforms = optional(list(string))
      }))

      locations = optional(object({
        included_locations     = optional(list(string), [])
        excluded_locations     = optional(list(string), [])
        included_location_keys = optional(list(string), [])
        excluded_location_keys = optional(list(string), [])
      }))

      devices = optional(object({
        filter = object({
          mode = string
          rule = string
        })
      }))

      client_applications = optional(object({
        included_service_principals = optional(list(string))
        excluded_service_principals = optional(list(string))

        filter = optional(object({
          mode = string
          rule = string
        }))
      }))
    })

    grant_controls = optional(object({
      operator                          = optional(string, "OR")
      built_in_controls                 = optional(list(string))
      custom_authentication_factors     = optional(list(string))
      terms_of_use                      = optional(list(string))
      authentication_strength_key       = optional(string)
      authentication_strength_policy_id = optional(string)
    }))

    session_controls = optional(object({
      application_enforced_restrictions_enabled = optional(bool)
      cloud_app_security_policy                 = optional(string)
      disable_resilience_defaults               = optional(bool)
      persistent_browser_mode                   = optional(string)
      sign_in_frequency                         = optional(number)
      sign_in_frequency_authentication_type     = optional(string)
      sign_in_frequency_interval                = optional(string)
      sign_in_frequency_period                  = optional(string)
    }))
  }))

  default = {}

  # ---------------------------------------------------------------------------------------------
  # The safety rail. Everything else in this variable is shape validation; this one is the reason
  # the module exists.
  # ---------------------------------------------------------------------------------------------
  validation {
    condition     = length(var.conditional_access_policies) == 0 ? true : length(var.break_glass_group_object_ids) > 0
    error_message = "break_glass_group_object_ids is required when any conditional access policy is declared. Create a cloud-only emergency access group, exclude nothing else from it, and pass its object id. Without one, a policy that blocks or demands MFA of all users locks every administrator out of the tenant and recovery is a support case."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      contains(["disabled", "enabled", "enabledForReportingButNotEnforced"], policy.state)
    ])
    error_message = "conditional_access_policies state must be enabled, disabled or enabledForReportingButNotEnforced."
  }

  # ---------------------------------------------------------------------------------------------
  # Shape rules the API enforces and the provider does not, so they fail at apply rather than plan.
  # ---------------------------------------------------------------------------------------------
  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      (policy.conditions.applications.included_applications == null) != (policy.conditions.applications.included_user_actions == null)
    ])
    error_message = "Each policy needs exactly one of conditions.applications.included_applications or included_user_actions. The API rejects both together and rejects neither."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies : anytrue([
        policy.conditions.users.included_users != null,
        policy.conditions.users.included_groups != null,
        policy.conditions.users.included_roles != null,
        length(policy.conditions.users.included_guests_or_external_users) > 0,
      ])
    ])
    error_message = "Each policy needs at least one of conditions.users.included_users, included_groups, included_roles or included_guests_or_external_users. A policy that includes nobody applies to nobody."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      anytrue([policy.grant_controls != null, policy.session_controls != null])
    ])
    error_message = "Each policy needs at least one of grant_controls or session_controls. A policy that grants and restricts nothing does nothing."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.grant_controls == null ? true : anytrue([
        policy.grant_controls.built_in_controls != null,
        policy.grant_controls.terms_of_use != null,
        policy.grant_controls.authentication_strength_key != null,
        policy.grant_controls.authentication_strength_policy_id != null,
      ])
    ])
    error_message = "grant_controls needs at least one of built_in_controls, terms_of_use, authentication_strength_key or authentication_strength_policy_id."
  }

  # block cannot be combined with anything else: the API treats it as the whole decision.
  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      (policy.grant_controls == null || try(policy.grant_controls.built_in_controls, null) == null)
      ? true
      : (contains(policy.grant_controls.built_in_controls, "block") ? length(policy.grant_controls.built_in_controls) == 1 : true)
    ])
    error_message = "A grant control of block cannot be combined with other built_in_controls; block is the whole decision. Split it into a separate policy."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.grant_controls == null ? true : contains(["AND", "OR"], policy.grant_controls.operator)
    ])
    error_message = "grant_controls operator must be AND or OR."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.grant_controls == null ? true : !(policy.grant_controls.authentication_strength_key != null && policy.grant_controls.authentication_strength_policy_id != null)
    ])
    error_message = "Set at most one of grant_controls.authentication_strength_key (a key in authentication_strength_policies) or authentication_strength_policy_id (one this module does not manage)."
  }

  # Cross-variable validation, which needs Terraform 1.9 or later.
  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      try(policy.grant_controls.authentication_strength_key, null) == null
      ? true
      : contains(keys(var.authentication_strength_policies), policy.grant_controls.authentication_strength_key)
    ])
    error_message = "A policy names an authentication_strength_key that is not a key in authentication_strength_policies."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.conditions.locations == null ? true : alltrue([
        for key in concat(policy.conditions.locations.included_location_keys, policy.conditions.locations.excluded_location_keys) :
        contains(keys(var.named_locations), key)
      ])
    ])
    error_message = "A policy names a location key that is not a key in named_locations. Use included_locations or excluded_locations for the literals All and AllTrusted, or for locations this module does not manage."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.conditions.locations == null
      ? true
      : length(concat(policy.conditions.locations.included_locations, policy.conditions.locations.included_location_keys)) > 0
    ])
    error_message = "A locations condition needs at least one included location, either a literal in included_locations or a key in included_location_keys."
  }

  # ---------------------------------------------------------------------------------------------
  # Enumerations.
  # ---------------------------------------------------------------------------------------------
  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies : alltrue([
        for client_app_type in policy.conditions.client_app_types : contains([
          "all", "browser", "easSupported", "exchangeActiveSync", "mobileAppsAndDesktopClients", "other",
        ], client_app_type)
      ])
    ])
    error_message = "client_app_types must be drawn from all, browser, easSupported, exchangeActiveSync, mobileAppsAndDesktopClients, other."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.grant_controls == null || try(policy.grant_controls.built_in_controls, null) == null ? true : alltrue([
        for control in policy.grant_controls.built_in_controls : contains([
          "approvedApplication", "block", "compliantApplication", "compliantDevice",
          "domainJoinedDevice", "mfa", "passwordChange", "unknownFutureValue",
        ], control)
      ])
    ])
    error_message = "built_in_controls must be drawn from approvedApplication, block, compliantApplication, compliantDevice, domainJoinedDevice, mfa, passwordChange, unknownFutureValue."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.conditions.sign_in_risk_levels == null ? true : alltrue([
        for level in policy.conditions.sign_in_risk_levels :
        contains(["hidden", "high", "low", "medium", "none", "unknownFutureValue"], level)
      ])
    ])
    error_message = "sign_in_risk_levels must be drawn from hidden, high, low, medium, none, unknownFutureValue."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.conditions.user_risk_levels == null ? true : alltrue([
        for level in policy.conditions.user_risk_levels :
        contains(["hidden", "high", "low", "medium", "none", "unknownFutureValue"], level)
      ])
    ])
    error_message = "user_risk_levels must be drawn from hidden, high, low, medium, none, unknownFutureValue."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.conditions.platforms == null ? true : alltrue([
        for platform in policy.conditions.platforms.included_platforms : contains([
          "all", "android", "iOS", "linux", "macOS", "unknownFutureValue", "windows", "windowsPhone",
        ], platform)
      ])
    ])
    error_message = "included_platforms must be drawn from all, android, iOS, linux, macOS, unknownFutureValue, windows, windowsPhone."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.session_controls == null || try(policy.session_controls.persistent_browser_mode, null) == null
      ? true
      : contains(["always", "never"], policy.session_controls.persistent_browser_mode)
    ])
    error_message = "session_controls persistent_browser_mode must be always or never."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      policy.session_controls == null || try(policy.session_controls.sign_in_frequency_period, null) == null
      ? true
      : contains(["days", "hours"], policy.session_controls.sign_in_frequency_period)
    ])
    error_message = "session_controls sign_in_frequency_period must be days or hours."
  }
}

variable "enforcement_acknowledged" {
  description = <<-EOT
    Keys of the policies you have decided to ENFORCE, having already run them in report-only and read
    what they would have done.

    A policy whose state is enabled but whose key is absent here is reported by a check block. The
    acknowledgement lives in code and gets reviewed in the pull request that enforces the policy, so
    the decision to start denying sign-ins is recorded next to the change that does it rather than
    inferred later from a state field.
  EOT

  type    = set(string)
  default = []
}
