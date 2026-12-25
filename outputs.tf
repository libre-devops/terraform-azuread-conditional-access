output "authentication_strength_policies" {
  description = "The authentication strengths, keyed by display name."
  value       = azuread_authentication_strength_policy.this
}

output "authentication_strength_policy_ids" {
  description = "Map of display name to id, in the form authentication_strength_policy_id takes."
  value       = { for name, policy in azuread_authentication_strength_policy.this : name => policy.id }
}

output "break_glass_group_object_ids" {
  description = "The emergency access groups given to the module, which every policy for users excludes."
  value       = var.break_glass_group_object_ids
}

output "conditional_access_policies" {
  description = "The conditional access policies, keyed as in conditional_access_policies."
  value       = azuread_conditional_access_policy.this
}

output "conditional_access_policy_ids" {
  description = "Map of policy key to object id."
  value       = { for key, policy in azuread_conditional_access_policy.this : key => policy.object_id }
}

output "disabled_policies" {
  description = "Keys of the policies with state disabled, sorted."
  value       = sort([for key, policy in var.conditional_access_policies : key if policy.state == "disabled"])
}

output "enforced_policies" {
  description = "Keys of the policies with state enabled, sorted. These block or challenge real sign-ins, so read this list in a pull request."
  value       = sort([for key, policy in var.conditional_access_policies : key if policy.state == "enabled"])
}

output "named_location_ids" {
  description = "Map of display name to object id, for a policy elsewhere."
  value       = { for name, location in azuread_named_location.this : name => location.object_id }
}

output "named_locations" {
  description = "The named locations, keyed by display name."
  value       = azuread_named_location.this
}

output "policy_excluded_groups" {
  description = "The groups that each policy excludes, the emergency access groups included, except in a policy for workload identities. Known after the apply when one of the groups is created in the same run."
  value       = { for key, policy in local.policies : key => sort(policy.excluded_groups) }
}

output "report_only_policies" {
  description = "Keys of the policies in report-only, sorted. They write to the sign-in logs and enforce nothing. Report-only does not evaluate a policy on user actions, and people can still be prompted by one that asks for a compliant device or uses a GPS location."
  value       = sort([for key, policy in var.conditional_access_policies : key if policy.state == "enabledForReportingButNotEnforced"])
}

output "trusted_named_locations" {
  description = "Names of the trusted locations, sorted. A policy that excludes AllTrusted lets everybody inside them past."
  value       = sort([for name, location in var.named_locations : name if try(location.ip.trusted, false)])
}
