<!--
  Header for the minimal example README. Edit this file, then run `just docs`
  (or ./Sort-LdoTerraform.ps1 -IncludeExamples) to regenerate the section between the markers.
  The example's main.tf is embedded into the README automatically (see .terraform-docs.yml).
-->
<div align="center">
  <a href="https://libredevops.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
      <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="200">
    </picture>
  </a>
</div>

# Minimal example

One named location, and no conditional access policies at all.

This is deliberately the safest thing the module can do. A named location is inert: it is a
definition that policies may refer to, and on its own it changes nobody's access. Because no policy
is declared, `break_glass_group_object_ids` is not required here.

The ranges are RFC 5737 documentation ranges, so the example names nothing real. `trusted` is kept
narrow on purpose, since anything inside a trusted location satisfies an
except-from-a-trusted-location control.

Run it with `just e2e minimal`, which applies the stack then always destroys it.

[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)

<!-- BEGIN_TF_DOCS -->
## Example configuration

```hcl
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
```

## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.9.0, < 2.0.0 |
| <a name="requirement_azuread"></a> [azuread](#requirement\_azuread) | >= 3.9.0, < 4.0.0 |

## Providers

No providers.

## Modules

| Name | Source | Version |
| ---- | ------ | ------- |
| <a name="module_conditional_access"></a> [conditional\_access](#module\_conditional\_access) | ../../ | n/a |

## Resources

No resources.

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_short"></a> [short](#input\_short) | Infix: short product code used in resource names. | `string` | `"ldo"` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_named_location_ids"></a> [named\_location\_ids](#output\_named\_location\_ids) | Map of display name to object id, for a policy elsewhere to reference. |
| <a name="output_trusted_named_locations"></a> [trusted\_named\_locations](#output\_trusted\_named\_locations) | Locations flagged trusted. Each is a bypass for any except-from-trusted-location control. |
<!-- END_TF_DOCS -->
