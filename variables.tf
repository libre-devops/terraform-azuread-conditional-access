variable "authentication_strength_policies" {
  description = <<-EOT
    Custom authentication strengths, keyed by display name: the combinations of sign-in methods that are
    good enough. The built-in mfa control accepts any second factor, a strength can ask for
    phishing-resistant ones only, such as fido2, windowsHelloForBusiness and x509CertificateMultiFactor.

    A policy uses one through its key, in grant_controls.authentication_strength_key.
  EOT

  type = map(object({
    allowed_combinations = set(string)
    description          = optional(string)
  }))

  default  = {}
  nullable = false

  validation {
    condition     = alltrue([for policy in var.authentication_strength_policies : length(policy.allowed_combinations) > 0])
    error_message = "Each authentication_strength_policies entry needs at least one of allowed_combinations, such as fido2."
  }
}

variable "break_glass_group_object_ids" {
  description = <<-EOT
    Object ids of the emergency access (break-glass) groups. The module adds them to the excluded groups
    of every policy for users, next to what the policy excludes itself. Required as soon as there is such
    a policy. A policy with client_applications is for workload identities, which a group does not
    protect, so they are left out there.

    The module does not check that a group exists, that it holds at least two cloud-only accounts, or that
    those can still sign in. Test them at least every 90 days:
    https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access
  EOT

  type     = list(string)
  default  = []
  nullable = false

  validation {
    condition = alltrue([
      for id in var.break_glass_group_object_ids :
      can(regex("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", id)) && id != "00000000-0000-0000-0000-000000000000"
    ])
    error_message = "Each break_glass_group_object_ids entry must be the object id (a GUID) of a group in the tenant, not a display name and not the all-zero id."
  }
}

variable "conditional_access_policies" {
  description = <<-EOT
    Conditional access policies, keyed by a handle that is also the display name unless display_name is set.

    state is report-only (enabledForReportingButNotEnforced) unless you say otherwise: the policy writes what
    it would have done to the sign-in logs and enforces nothing. There are three exceptions. Report-only
    does not evaluate a policy on user actions. One that asks for a compliant device can keep asking
    people on macOS, iOS and Android to pick a certificate. One that uses a GPS location asks people to
    share where they are, and can block those who do not. Set state to enabled to enforce a policy, and
    name its key in enforcement_acknowledged.

    Users and groups take object ids, roles take role template ids, applications take client ids, and service
    principals take the object id of the enterprise application, not the one of the app registration.

    conditions:
      - locations: included_location_keys and excluded_location_keys take keys of named_locations.
        included_locations and excluded_locations take All, AllTrusted or ids of other locations.
      - applications.filter: with mode include, leave included_applications out. Next to All, the filter
        may be ignored: https://github.com/hashicorp/terraform-provider-azuread/issues/1882
      - included_guests_or_external_users and excluded_guests_or_external_users: external_tenants means every
        organisation, unless you give membership_kind enumerated and members. Write the types in the order in
        which Graph returns them, or every plan shows a change: internalGuest, b2bCollaborationGuest,
        b2bCollaborationMember, b2bDirectConnectUser, otherExternalUser, serviceProvider
        (https://github.com/hashicorp/terraform-provider-azuread/issues/1794).
      - client_applications: a policy for workload identities. It can only block, and its users are ["None"].

    grant_controls:
      - operator: AND asks for all the controls, OR for one of them. A policy with more than one control has
        to say which. With one control the module sends OR.
      - authentication_strength_key takes a key of authentication_strength_policies.
        authentication_strength_policy_id takes any other strength, as
        /policies/authenticationStrengthPolicies/00000000-0000-0000-0000-000000000000.
      - approvedApplication is retired: since 30 June 2026 Entra ID takes no new or changed policy with it.
  EOT

  type = map(object({
    display_name = optional(string)
    state        = optional(string, "enabledForReportingButNotEnforced")

    conditions = object({
      client_app_types                     = optional(list(string), ["all"])
      sign_in_risk_levels                  = optional(list(string), [])
      user_risk_levels                     = optional(list(string), [])
      service_principal_risk_levels        = optional(list(string), [])
      insider_risk_levels                  = optional(string)
      authentication_flow_transfer_methods = optional(set(string), [])

      applications = object({
        included_applications = optional(list(string), [])
        included_user_actions = optional(list(string), [])
        excluded_applications = optional(list(string), [])

        filter = optional(object({
          mode = string
          rule = string
        }))
      })

      users = object({
        included_users  = optional(list(string), [])
        included_groups = optional(list(string), [])
        included_roles  = optional(list(string), [])

        excluded_users  = optional(list(string), [])
        excluded_groups = optional(list(string), [])
        excluded_roles  = optional(list(string), [])

        included_guests_or_external_users = optional(object({
          guest_or_external_user_types = list(string)

          external_tenants = optional(object({
            membership_kind = optional(string, "all")
            members         = optional(list(string), [])
          }), {})
        }))

        excluded_guests_or_external_users = optional(object({
          guest_or_external_user_types = list(string)

          external_tenants = optional(object({
            membership_kind = optional(string, "all")
            members         = optional(list(string), [])
          }), {})
        }))
      })

      platforms = optional(object({
        included_platforms = list(string)
        excluded_platforms = optional(list(string), [])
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
        included_service_principals = optional(list(string), [])
        excluded_service_principals = optional(list(string), [])

        filter = optional(object({
          mode = string
          rule = string
        }))
      }))
    })

    grant_controls = optional(object({
      operator                          = optional(string)
      built_in_controls                 = optional(list(string), [])
      custom_authentication_factors     = optional(list(string), [])
      terms_of_use                      = optional(list(string), [])
      authentication_strength_key       = optional(string)
      authentication_strength_policy_id = optional(string)
    }))

    session_controls = optional(object({
      application_enforced_restrictions_enabled = optional(bool, false)
      cloud_app_security_policy                 = optional(string)
      disable_resilience_defaults               = optional(bool, false)
      persistent_browser_mode                   = optional(string)
      sign_in_frequency                         = optional(number)
      sign_in_frequency_authentication_type     = optional(string)
      sign_in_frequency_interval                = optional(string)
      sign_in_frequency_period                  = optional(string)
    }))
  }))

  default  = {}
  nullable = false

  # No policy for users without somebody who stays outside it.
  validation {
    condition = length(var.break_glass_group_object_ids) > 0 || alltrue([
      for policy in var.conditional_access_policies : policy.conditions.client_applications != null
    ])
    error_message = "conditional_access_policies has a policy for users, so break_glass_group_object_ids needs the object id of a group that holds only your cloud-only emergency access accounts. Without one, a mistake in a policy can keep every administrator out of the tenant."
  }

  # An empty list says nothing, so the rules count entries.
  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      (length(policy.conditions.applications.included_applications) > 0 || try(policy.conditions.applications.filter.mode == "include", false))
      != (length(policy.conditions.applications.included_user_actions) > 0)
    ])
    error_message = "conditions.applications needs either included_applications or included_user_actions, with at least one entry. A filter with mode include counts as an application."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies : !contains(policy.conditions.applications.included_applications, "All")
      if try(policy.conditions.applications.filter.mode == "include", false)
    ])
    error_message = "conditions.applications has a filter with mode include next to included_applications = [\"All\"], which may cover every application. Write included_applications = [] so that the filter decides."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies : length(concat(
        policy.conditions.users.included_users,
        policy.conditions.users.included_groups,
        policy.conditions.users.included_roles,
      )) > 0 || policy.conditions.users.included_guests_or_external_users != null
    ])
    error_message = "conditions.users needs at least one entry in included_users, included_groups, included_roles or included_guests_or_external_users."
  }

  validation {
    condition = alltrue(flatten([
      for users in values(var.conditional_access_policies)[*].conditions.users : [
        for id in concat(
          users.included_users,
          users.excluded_users,
          users.included_groups,
          users.excluded_groups,
          users.included_roles,
          users.excluded_roles,
        ) : can(regex("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$", id))
        if !contains(["all", "guestsorexternalusers", "none"], lower(id))
      ]
    ]))
    error_message = "conditions.users takes ids and not names: the object ids of users and groups, and the template ids of roles. The words All, None and GuestsOrExternalUsers go in included_users and excluded_users."
  }

  validation {
    condition = alltrue(flatten([
      for users in values(var.conditional_access_policies)[*].conditions.users : [
        for id in concat(users.included_groups, users.excluded_groups, users.included_roles, users.excluded_roles) :
        !contains(["all", "guestsorexternalusers", "none"], lower(id))
      ]
    ]))
    error_message = "conditions.users has All, None or GuestsOrExternalUsers as a group or a role. These words go in included_users and excluded_users."
  }

  validation {
    condition = alltrue(flatten([
      for users in values(var.conditional_access_policies)[*].conditions.users : [
        for guests in [users.included_guests_or_external_users, users.excluded_guests_or_external_users] :
        length(guests.external_tenants.members) > 0 if try(guests.external_tenants.membership_kind == "enumerated", false)
      ]
    ]))
    error_message = "external_tenants with membership_kind = \"enumerated\" needs the tenant ids of the organisations in members."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      length(setintersection(policy.conditions.users.included_users, ["All", "GuestsOrExternalUsers", "None"])) == 0
      if policy.conditions.users.included_guests_or_external_users != null
    ])
    error_message = "conditions.users cannot have included_guests_or_external_users next to All, GuestsOrExternalUsers or None in included_users. Leave one of the two out. All covers guests as well."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies : alltrue([
        policy.conditions.users.included_users == tolist(["None"]),
        length(concat(policy.conditions.users.included_groups, policy.conditions.users.included_roles)) == 0,
        try(contains(policy.grant_controls.built_in_controls, "block"), false),
      ]) if policy.conditions.client_applications != null
    ])
    error_message = "A policy with conditions.client_applications is for workload identities, and can only block them. Write users = { included_users = [\"None\"] } and grant_controls = { built_in_controls = [\"block\"] }."
  }

  # A condition that is left out has no entry here, so try answers for it.
  validation {
    condition = alltrue(flatten([
      for policy in var.conditional_access_policies : [
        length(policy.conditions.client_app_types) > 0,
        try(length(policy.conditions.platforms.included_platforms) > 0, true),
        try(length(concat(policy.conditions.locations.included_locations, policy.conditions.locations.included_location_keys)) > 0, true),
        try(length(policy.conditions.users.included_guests_or_external_users.guest_or_external_user_types) > 0, true),
        try(length(policy.conditions.users.excluded_guests_or_external_users.guest_or_external_user_types) > 0, true),
        try(length(policy.conditions.client_applications.included_service_principals) > 0 || policy.conditions.client_applications.filter != null, true),
      ]
    ]))
    error_message = "client_app_types, platforms, locations, client_applications and guest_or_external_user_types in conditions have to include something. Leave out what the policy does not need. For everything but what you exclude, write included_platforms = [\"all\"], included_locations = [\"All\"] or included_service_principals = [\"ServicePrincipalsInMyTenant\"]."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies : length(setsubtract(
        concat(policy.conditions.locations.included_location_keys, policy.conditions.locations.excluded_location_keys),
        keys(var.named_locations),
      )) == 0 if policy.conditions.locations != null
    ])
    error_message = "included_location_keys and excluded_location_keys take keys of named_locations. Write All, AllTrusted or the id of any other location in included_locations or excluded_locations."
  }

  # Graph answers with its own spelling, so a plan with another one never settles, and the checks miss it.
  validation {
    condition = alltrue(flatten([
      for policy in var.conditional_access_policies : [
        for word in concat(
          policy.conditions.applications.included_applications,
          policy.conditions.applications.excluded_applications,
          policy.conditions.applications.included_user_actions,
          policy.conditions.users.included_users,
          policy.conditions.users.excluded_users,
          try(policy.conditions.locations.included_locations, []),
          try(policy.conditions.locations.excluded_locations, []),
          try(policy.conditions.client_applications.included_service_principals, []),
          ) : [
          for keyword in ["All", "AllTrusted", "GuestsOrExternalUsers", "MicrosoftAdminPortals", "None", "Office365", "ServicePrincipalsInMyTenant", "urn:user:registerdevice", "urn:user:registersecurityinfo"] :
          word == keyword || lower(word) != lower(keyword)
        ]
      ]
    ]))
    error_message = "conditions has a keyword in the wrong case. Write it as All, AllTrusted, GuestsOrExternalUsers, MicrosoftAdminPortals, None, Office365, ServicePrincipalsInMyTenant, urn:user:registerdevice or urn:user:registersecurityinfo."
  }

  # Everything in grant_controls but the operator is a control.
  validation {
    condition = alltrue([
      for grant in values(var.conditional_access_policies)[*].grant_controls :
      length(compact(flatten([for name, value in grant : value if name != "operator"]))) > 0
      if grant != null
    ])
    error_message = "grant_controls needs at least one entry in built_in_controls, custom_authentication_factors or terms_of_use, or an authentication strength. Leave grant_controls out of a policy that has only session controls."
  }

  validation {
    condition = alltrue([
      for grant in values(var.conditional_access_policies)[*].grant_controls :
      grant.operator != null || length(compact(flatten([for name, value in grant : value if name != "operator"]))) <= 1
      if grant != null
    ])
    error_message = "grant_controls has more than one control and no operator. Set operator to AND to ask for all of them, or to OR to ask for one."
  }

  validation {
    condition = alltrue([
      for grant in values(var.conditional_access_policies)[*].grant_controls :
      !contains(grant.built_in_controls, "block") || length(compact(flatten([for name, value in grant : value if name != "operator"]))) == 1
      if grant != null
    ])
    error_message = "grant_controls has block next to another control. Leave the others out, or put them in a policy of their own."
  }

  validation {
    condition = alltrue([
      for grant in values(var.conditional_access_policies)[*].grant_controls : length(compact([
        grant.authentication_strength_key,
        grant.authentication_strength_policy_id,
        contains(grant.built_in_controls, "mfa") ? "mfa" : null,
      ])) <= 1 if grant != null
    ])
    error_message = "grant_controls takes one of authentication_strength_key, authentication_strength_policy_id and the built-in control mfa. Entra ID does not accept mfa together with a strength."
  }

  validation {
    condition = alltrue([
      for grant in values(var.conditional_access_policies)[*].grant_controls :
      contains(keys(var.authentication_strength_policies), grant.authentication_strength_key)
      if try(grant.authentication_strength_key, null) != null
    ])
    error_message = "authentication_strength_key takes a key of authentication_strength_policies. Write the id of any other strength in authentication_strength_policy_id."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies : alltrue([
        contains(policy.grant_controls.built_in_controls, "mfa"),
        length(compact(flatten([for name, value in policy.grant_controls : value if name != "operator"]))) == 2,
        policy.grant_controls.operator == "AND",
        length(policy.conditions.user_risk_levels) > 0,
        contains(policy.conditions.applications.included_applications, "All"),
        length(policy.conditions.applications.excluded_applications) == 0,
        policy.conditions.client_app_types == tolist(["all"]),
        length(policy.conditions.sign_in_risk_levels) == 0,
        policy.conditions.insider_risk_levels == null,
        length(policy.conditions.authentication_flow_transfer_methods) == 0,
        policy.conditions.platforms == null,
        policy.conditions.locations == null,
        policy.conditions.devices == null,
        policy.session_controls == null || try(policy.session_controls.sign_in_frequency_interval == "everyTime", false),
        try(policy.session_controls.cloud_app_security_policy, null) == null,
      ]) if try(contains(policy.grant_controls.built_in_controls, "passwordChange"), false)
    ])
    error_message = "passwordChange works only with built_in_controls = [\"mfa\", \"passwordChange\"], operator = \"AND\", user_risk_levels and included_applications = [\"All\"], without excluded_applications and without any other condition than users. Its only session control is sign_in_frequency_interval = \"everyTime\"."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies :
      length(setsubtract(try(policy.grant_controls.built_in_controls, []), ["mfa"])) == 0
      if contains(policy.conditions.applications.included_user_actions, "urn:user:registerdevice")
    ])
    error_message = "A policy on urn:user:registerdevice can ask only for mfa or for an authentication strength."
  }

  validation {
    condition = alltrue([
      for session in values(var.conditional_access_policies)[*].session_controls : anytrue([
        session.application_enforced_restrictions_enabled,
        session.cloud_app_security_policy != null,
        session.disable_resilience_defaults,
        session.persistent_browser_mode != null,
        coalesce(session.sign_in_frequency, 0) > 0,
        session.sign_in_frequency_interval == "everyTime",
      ]) if session != null
    ])
    error_message = "session_controls switches nothing on. Set one of its controls, or leave session_controls out."
  }

  validation {
    condition = alltrue([
      for policy in var.conditional_access_policies : contains(policy.conditions.applications.included_applications, "All")
      if try(policy.session_controls.persistent_browser_mode, null) != null
    ])
    error_message = "persistent_browser_mode works only in a policy for every application. Write included_applications = [\"All\"], or leave persistent_browser_mode out."
  }

  # The provider leaves these out of what it sends, and shows them as a change in every plan.
  validation {
    condition = alltrue([
      for session in values(var.conditional_access_policies)[*].session_controls :
      !(session.application_enforced_restrictions_enabled || session.disable_resilience_defaults)
      if try(session.sign_in_frequency_interval == "everyTime", false)
    ])
    error_message = "session_controls has sign_in_frequency_interval = \"everyTime\" next to application_enforced_restrictions_enabled or disable_resilience_defaults, which do not go together. Put them in a policy of their own."
  }
}

variable "enforcement_acknowledged" {
  description = <<-EOT
    Keys of the policies you have decided to enforce, after reading what they did in report-only. A check
    warns about a policy with state enabled that is not named here, so that the decision is written down in
    the change that starts to block people. The checks on wide blocks leave the policies named here alone.
  EOT

  type     = set(string)
  default  = []
  nullable = false
}

variable "named_locations" {
  description = <<-EOT
    Named locations, keyed by display name. Each has either an ip block or a country block.

    ip_ranges are IPv4 or IPv6 ranges in CIDR notation, with a prefix length of 9 or more. With trusted,
    a policy that excludes AllTrusted lets everybody inside those ranges past, so keep them narrow.

    countries_and_regions are two-letter codes in capitals. With country_lookup_method =
    "authenticatorAppGps", people are asked to share their location, in a report-only policy too.

    Entra ID allows 195 named locations with IP ranges, and 2000 ranges in each:
    https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network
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

  default  = {}
  nullable = false

  validation {
    condition = alltrue([
      for location in var.named_locations :
      length(location.ip.ip_ranges) > 0 && alltrue([for range in location.ip.ip_ranges : try(tonumber(split("/", range)[1]) >= 9, false)])
      if location.ip != null
    ])
    error_message = "ip_ranges in named_locations needs at least one range, each in CIDR notation with a prefix length of 9 or more, such as 203.0.113.0/24."
  }

  validation {
    condition = alltrue([
      for location in var.named_locations :
      length(location.country.countries_and_regions) > 0 && alltrue([for code in location.country.countries_and_regions : can(regex("^[A-Z]{2}$", code))])
      if location.country != null
    ])
    error_message = "countries_and_regions in named_locations needs at least one country, each as its two-letter ISO 3166 code in capitals, such as GB."
  }
}

variable "timeouts" {
  description = "Timeouts for every resource of the module, as Go durations such as 5m. Unset keys use the provider's defaults."

  type = object({
    create = optional(string)
    delete = optional(string)
    read   = optional(string)
    update = optional(string)
  })

  default  = {}
  nullable = false
}
