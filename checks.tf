locals {
  # Policies whose state is enabled without the key appearing in the acknowledgement list.
  unacknowledged_enforcement = sort(tolist(setsubtract(
    toset([for key, policy in var.conditional_access_policies : key if policy.state == "enabled"]),
    var.enforcement_acknowledged,
  )))

  # The lockout shape: a block grant, every application, every user, AND a client app type that
  # covers interactive sign-in.
  #
  # The client app type clause is what makes this check worth having rather than noise. Microsoft's
  # own recommended baseline for blocking legacy authentication is block + All applications + All
  # users, and it is safe precisely because client_app_types narrows it to exchangeActiveSync and
  # other. Flagging that would flag the most standard policy in existence. What is actually
  # dangerous is the same policy reaching browsers and modern clients, which denies interactive
  # sign-in to the whole tenant.
  tenant_wide_block_policies = sort([
    for key, policy in var.conditional_access_policies : key
    if(
      try(contains(policy.grant_controls.built_in_controls, "block"), false)
      && try(contains(policy.conditions.applications.included_applications, "All"), false)
      && try(contains(policy.conditions.users.included_users, "All"), false)
      && anytrue([
        contains(policy.conditions.client_app_types, "all"),
        contains(policy.conditions.client_app_types, "browser"),
      ])
    )
  ])

  # Trusted named locations broader than a /16. A trusted location satisfies "except from a trusted
  # location", so its size is the size of the bypass.
  broad_trusted_locations = {
    for name, location in var.named_locations :
    name => [
      for range in location.ip.ip_ranges : range
      if(
        length(regexall("^[0-9.]+/([0-9]{1,2})$", range)) > 0
        ? tonumber(one(regexall("^[0-9.]+/([0-9]{1,2})$", range))[0]) < 16
        : false
      )
    ]
    if location.ip == null ? false : location.ip.trusted
  }

  broad_trusted_locations_with_hits = {
    for name, ranges in local.broad_trusted_locations : name => ranges if length(ranges) > 0
  }

}

# check blocks run after plan and apply and warn without blocking. Conditional access is the one
# place in a tenant where a clean apply can deny everybody access to everything, so these lean
# towards being noticed.

# The default state is report-only, so reaching enabled is deliberate. This records that it was.
check "enforcement_is_acknowledged" {
  assert {
    condition     = length(local.unacknowledged_enforcement) == 0
    error_message = "These policies are set to enabled but are not named in enforcement_acknowledged: ${join(", ", local.unacknowledged_enforcement)}. Run a policy in report-only first, read the sign-in logs for what it would have done, then add its key to enforcement_acknowledged in the same change that enforces it (advisory)."
  }
}

# Block, all applications, all users. Legitimate for a documented control such as blocking legacy
# authentication, and catastrophic when it lands by accident.
check "tenant_wide_block_is_intentional" {
  assert {
    condition     = length(local.tenant_wide_block_policies) == 0
    error_message = "These policies block ALL users from ALL applications: ${join(", ", local.tenant_wide_block_policies)}. The break-glass groups are excluded automatically, so recovery is possible, but confirm the client_app_types and other conditions narrow this to what you meant, because as written it denies the tenant (advisory)."
  }
}

# A trusted location is a bypass, and a large one is a large bypass.
check "trusted_locations_are_narrow" {
  assert {
    condition     = length(local.broad_trusted_locations_with_hits) == 0
    error_message = "These trusted named locations contain ranges broader than a /16: ${join("; ", [for name, ranges in local.broad_trusted_locations_with_hits : "${name} -> ${join(", ", ranges)}"])}. Anything inside a trusted location satisfies an except-from-trusted-location control, so the range is the size of the bypass (advisory)."
  }
}

# Note: there is deliberately NO check for a policy using the built-in mfa control rather than a
# named authentication strength. Preferring phishing-resistant methods is real advice, and it is on
# the authentication_strength_policies variable and in the README, but requiring built-in MFA is a
# standard and legitimate configuration in most tenants. A check that fires on every plan for a
# normal setup teaches people to ignore checks, which costs more than it saves.
