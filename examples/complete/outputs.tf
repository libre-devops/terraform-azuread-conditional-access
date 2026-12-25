output "authentication_strength_policy_ids" {
  description = "Map of display name to authentication strength id."
  value       = module.conditional_access.authentication_strength_policy_ids
}

output "break_glass_group_object_ids" {
  description = "The emergency access group that every policy excludes. Add its members by hand."
  value       = module.conditional_access.break_glass_group_object_ids
}

output "conditional_access_policy_ids" {
  description = "Map of policy key to object id."
  value       = module.conditional_access.conditional_access_policy_ids
}

output "enforced_policies" {
  description = "Policies that block or challenge sign-ins. Empty in this example."
  value       = module.conditional_access.enforced_policies
}

output "named_location_ids" {
  description = "Map of display name to object id."
  value       = module.conditional_access.named_location_ids
}

output "policy_excluded_groups" {
  description = "The groups that each policy excludes. The first plan does not know them, because the group is made in the same run."
  value       = module.conditional_access.policy_excluded_groups
}

output "report_only_policies" {
  description = "Policies that write to the sign-in logs and enforce nothing."
  value       = module.conditional_access.report_only_policies
}
