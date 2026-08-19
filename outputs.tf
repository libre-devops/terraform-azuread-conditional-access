output "conditional_access_policies" {
  description = "The full conditional access policy objects, keyed by the caller's handle."
  value       = azuread_conditional_access_policy.this
}

output "conditional_access_policy_ids" {
  description = "Map of the caller's handle to the policy object id."
  value       = { for key, policy in azuread_conditional_access_policy.this : key => policy.object_id }
}

output "enforced_policies" {
  description = "Policies currently in the enabled state, sorted. This is the line worth reviewing in a pull request, because everything here is denying or challenging real sign-ins."
  value       = sort([for key, policy in var.conditional_access_policies : key if policy.state == "enabled"])
}

output "report_only_policies" {
  description = "Policies in report-only, sorted. Each is writing to the sign-in logs without affecting access, which is where a policy should live until its impact has been read."
  value       = sort([for key, policy in var.conditional_access_policies : key if policy.state == "enabledForReportingButNotEnforced"])
}

output "disabled_policies" {
  description = "Policies deployed but switched off, sorted."
  value       = sort([for key, policy in var.conditional_access_policies : key if policy.state == "disabled"])
}

output "break_glass_group_object_ids" {
  description = "The break-glass groups excluded from every policy this module created. Echoed back so a downstream check can assert the module was given the groups the estate expects, rather than an empty list."
  value       = var.break_glass_group_object_ids
}

output "policy_excluded_groups" {
  description = "The effective excluded groups per policy, after the break-glass groups are merged in. The answer to 'is this policy survivable', without reading the portal."
  value       = { for key, policy in local.policies : key => sort(policy.excluded_groups) }
}

output "named_locations" {
  description = "The full named location objects, keyed by display name."
  value       = azuread_named_location.this
}

output "named_location_ids" {
  description = "Map of display name to object id. Pass one of these to another module, or into a policy this module does not manage."
  value       = { for name, location in azuread_named_location.this : name => location.object_id }
}

output "trusted_named_locations" {
  description = "Named locations flagged trusted, sorted. Each one is a bypass for any except-from-trusted-location control, so it is worth asserting against."
  value       = sort([for name, location in var.named_locations : name if try(location.ip.trusted, false)])
}

output "authentication_strength_policies" {
  description = "The full authentication strength policy objects, keyed by display name."
  value       = azuread_authentication_strength_policy.this
}

output "authentication_strength_policy_ids" {
  description = "Map of display name to policy id."
  value       = { for name, policy in azuread_authentication_strength_policy.this : name => policy.id }
}
