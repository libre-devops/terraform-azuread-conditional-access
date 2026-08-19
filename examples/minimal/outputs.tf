output "named_location_ids" {
  description = "Map of display name to object id, for a policy elsewhere to reference."
  value       = module.conditional_access.named_location_ids
}

output "trusted_named_locations" {
  description = "Locations flagged trusted. Each is a bypass for any except-from-trusted-location control."
  value       = module.conditional_access.trusted_named_locations
}
