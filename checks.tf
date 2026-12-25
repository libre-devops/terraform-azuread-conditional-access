locals {
  unacknowledged_policies = sort([
    for key, policy in var.conditional_access_policies : key
    if policy.state == "enabled" && !contains(var.enforcement_acknowledged, key)
  ])

  unknown_acknowledgements = sort(setsubtract(var.enforcement_acknowledged, keys(var.conditional_access_policies)))

  # Policies that block every application, with no condition that keeps them off most sign-ins. Every
  # location except a few is no such condition: one wrong range locks the tenant out. An acknowledged
  # policy is meant that way.
  broad_blocks = {
    for key, policy in var.conditional_access_policies : key => policy.conditions if alltrue([
      policy.state != "disabled",
      !contains(var.enforcement_acknowledged, key),
      try(contains(policy.grant_controls.built_in_controls, "block"), false),
      contains(policy.conditions.applications.included_applications, "All"),
      try(contains(policy.conditions.locations.included_locations, "All"), true),
      try(contains(policy.conditions.platforms.included_platforms, "all") && length(policy.conditions.platforms.excluded_platforms) == 0, true),
      policy.conditions.devices == null,
      policy.conditions.insider_risk_levels == null,
      length(concat(
        policy.conditions.sign_in_risk_levels,
        policy.conditions.user_risk_levels,
        policy.conditions.service_principal_risk_levels,
        tolist(policy.conditions.authentication_flow_transfer_methods),
      )) == 0,
    ])
  }

  # The usual block of legacy authentication names none of these client types, so it is not in here.
  tenant_wide_blocks = sort([
    for key, conditions in local.broad_blocks : key
    if contains(conditions.users.included_users, "All")
    && length(setintersection(conditions.client_app_types, ["all", "browser", "mobileAppsAndDesktopClients"])) > 0
  ])

  service_principal_blocks = sort([
    for key, conditions in local.broad_blocks : key
    if try(alltrue([
      contains(conditions.client_applications.included_service_principals, "ServicePrincipalsInMyTenant"),
      length(conditions.client_applications.excluded_service_principals) == 0,
      conditions.client_applications.filter == null,
    ]), false)
  ])

  # Everybody inside a trusted location, or one that a policy excludes, gets past a control.
  exempt_locations = concat(
    [for name, location in var.named_locations : name if try(location.ip.trusted, false)],
    flatten([for policy in var.conditional_access_policies : try(policy.conditions.locations.excluded_location_keys, [])]),
  )

  broad_exempt_ranges = sort(distinct(flatten([
    for name in local.exempt_locations : [
      for range in try(var.named_locations[name].ip.ip_ranges, []) : "${name} (${range})"
      if tonumber(split("/", range)[1]) < (strcontains(range, ":") ? 32 : 16)
    ]
  ])))
}

# Checks warn, and never stop a run.
check "enforcement_is_acknowledged" {
  assert {
    condition     = length(local.unacknowledged_policies) == 0
    error_message = "These policies have state enabled and are not named in enforcement_acknowledged: ${join(", ", local.unacknowledged_policies)}. Run a policy in report-only first and read in the sign-in logs what it would have done. Then add its key to enforcement_acknowledged in the change that enforces it (advisory)."
  }
}

check "acknowledged_policies_exist" {
  assert {
    condition     = length(local.unknown_acknowledgements) == 0
    error_message = "enforcement_acknowledged names policies that do not exist: ${join(", ", local.unknown_acknowledgements)}. Write keys of conditional_access_policies, and remove the ones that are gone (advisory)."
  }
}

check "tenant_wide_block_is_intentional" {
  assert {
    condition     = length(local.tenant_wide_blocks) == 0
    error_message = "These policies block every user from every application, apart from what they exclude: ${join(", ", local.tenant_wide_blocks)}. Narrow them with client_app_types or another condition. If you mean it, add their keys to enforcement_acknowledged (advisory)."
  }
}

check "service_principal_block_is_intentional" {
  assert {
    condition     = length(local.service_principal_blocks) == 0
    error_message = "These policies block every service principal of the tenant, which can stop the pipelines that run Terraform: ${join(", ", local.service_principal_blocks)}. Name the ones to block in included_service_principals, or put the ones that must keep working in excluded_service_principals. If you mean it, add their keys to enforcement_acknowledged (advisory)."
  }
}

check "exempt_ranges_are_narrow" {
  assert {
    condition     = length(local.broad_exempt_ranges) == 0
    error_message = "These named locations are trusted, or excluded by a policy, and have a wide range: ${join(", ", local.broad_exempt_ranges)}. Everybody inside it gets past the control. Keep IPv4 ranges at /16 or narrower, and IPv6 ranges at /32 or narrower (advisory)."
  }
}
