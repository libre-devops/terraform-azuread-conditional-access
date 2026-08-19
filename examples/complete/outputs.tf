output "conditional_access_policy_ids" {
  description = "Map of the caller's handle to the policy object id."
  value       = module.conditional_access.conditional_access_policy_ids
}

output "enforced_policies" {
  description = "Policies actively denying or challenging sign-ins. Empty in this example by design."
  value       = module.conditional_access.enforced_policies
}

output "report_only_policies" {
  description = "Policies writing to the sign-in logs without affecting access."
  value       = module.conditional_access.report_only_policies
}

output "policy_excluded_groups" {
  description = "Effective excluded groups per policy after the break-glass groups are merged in. The answer to whether each policy is survivable."
  value       = module.conditional_access.policy_excluded_groups
}

output "break_glass_group_object_id" {
  description = "The emergency access group excluded from every policy. Add its members by hand."
  value       = azuread_group.break_glass.object_id
}

output "named_location_ids" {
  description = "Map of display name to object id."
  value       = module.conditional_access.named_location_ids
}

output "authentication_strength_policy_ids" {
  description = "Map of display name to authentication strength policy id."
  value       = module.conditional_access.authentication_strength_policy_ids
}
