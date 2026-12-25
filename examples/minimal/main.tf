# One named location and no policies, so no emergency access group is needed. Nobody's sign-in changes until a
# policy refers to the location.
module "conditional_access" {
  source = "../../"

  named_locations = {
    "${var.short} office ranges" = {
      # Documentation ranges (RFC 5737). Write your own egress ranges here.
      ip = { ip_ranges = ["203.0.113.0/24", "198.51.100.0/24"] }
    }
  }
}
