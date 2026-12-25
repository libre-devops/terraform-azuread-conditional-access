output "named_location_ids" {
  description = "Map of display name to object id, for a policy elsewhere."
  value       = module.conditional_access.named_location_ids
}
