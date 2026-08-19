# Minimal call: one named location, and no policies at all.
#
# This is deliberately the safest thing the module can do. A named location is inert: it is a
# definition that policies may refer to, and on its own it changes nobody's access. Because it
# declares no policies, break_glass_group_object_ids is not required here.
#
# The complete example is the one that creates policies, and it carries a warning for that reason.
module "conditional_access" {
  source = "../../"

  named_locations = {
    "${var.short} office ranges" = {
      ip = {
        # Documentation ranges (RFC 5737), so this example names nothing real. Replace with your own
        # egress ranges before using it.
        ip_ranges = ["203.0.113.0/24", "198.51.100.0/24"]

        # Trusted is a bypass: anything inside a trusted location satisfies an
        # except-from-a-trusted-location control. Kept narrow on purpose, and the module warns if a
        # trusted range is broader than a /16.
        trusted = true
      }
    }
  }
}
