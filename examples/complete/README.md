<!--
  Header for the complete example README. Edit this file, then run `just docs`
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

# Complete example

Four policies in report-only: a block of legacy authentication, phishing-resistant MFA for privileged roles,
MFA outside the office, and a block of guests from other countries. With them come the emergency access group
that all four exclude, two named locations and an authentication strength.

**This changes the Conditional Access configuration of a tenant, so use a test tenant.** With the Azure CLI,
`az account show --query tenantId` says which one you are signed in to. Sign in as a service principal, because
[a person cannot make an authentication strength](https://github.com/Azure/azure-cli/issues/33062) with the Azure CLI.
It needs the [permissions](../../README.md#permissions-roles-and-licences) for a group that is assignable to roles as
well.

The four enforce nothing, because none of them asks for what report-only
[treats differently](../../README.md#report-only): a user action, a compliant device or a GPS location. Before you
enforce one, add at least two cloud-only accounts to the emergency access group by hand, and sign in with each.
Before you enforce the one for privileged roles, have every administrator register a passkey, Windows Hello for
Business or a certificate: whoever has none of them is locked out.

Run it with `just e2e complete`, which applies the stack then always destroys it, the group included.

[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)

<!-- BEGIN_TF_DOCS -->
## Example configuration

```hcl
# Four policies, an emergency access group that they all exclude, and the locations and the strength they use.
# Every policy is in report-only: it writes what it would have done to the sign-in logs, and enforces nothing.

locals {
  # The roles for which Microsoft recommends phishing-resistant MFA, with their template ids:
  # https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa
  privileged_roles = {
    "Application Administrator"               = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"
    "Authentication Administrator"            = "c4e39bd9-1100-46d3-8c65-fb160da0071f"
    "Billing Administrator"                   = "b0f54661-2d74-4c50-afa3-1ec803f12efe"
    "Cloud Application Administrator"         = "158c047a-c907-4556-b7ef-446551a6b5f7"
    "Conditional Access Administrator"        = "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9"
    "Exchange Administrator"                  = "29232cdf-9323-42fd-ade2-1d097af3e4de"
    "Global Administrator"                    = "62e90394-69f5-4237-9190-012177145e10"
    "Helpdesk Administrator"                  = "729827e3-9c14-49f7-bb1b-9608f156bbb8"
    "Password Administrator"                  = "966707d0-3269-4727-9be2-8c3a10f19b9d"
    "Privileged Authentication Administrator" = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13"
    "Privileged Role Administrator"           = "e8611ab8-c189-46e8-94e1-60213ab1f814"
    "Security Administrator"                  = "194ae4cb-b126-40b2-bd5b-6091b380977d"
    "SharePoint Administrator"                = "f28a1f50-f6e7-4571-818b-6a12f2af6b6c"
    "User Administrator"                      = "fe930be7-5e62-47db-91af-98c3a49a38b1"
  }
}

# Because this group is assignable to roles, only privileged administrators and its owner, the identity that
# runs Terraform, can change who is in it. Put at least two cloud-only accounts in it by hand.
#
# Outside a test, keep this group in a configuration of its own, with prevent_destroy on the resource. A module
# call cannot have prevent_destroy, and this example has to be destroyed again.
module "emergency_access" {
  source  = "libre-devops/group/azuread"
  version = "~> 4.0"

  groups = {
    "grp-${var.short}-emergency-access" = {
      description        = "Emergency access accounts, excluded from Conditional Access. Members are added by hand."
      assignable_to_role = true

      # Terraform makes the group and leaves its members alone.
      membership_management = "separate"
    }
  }
}

module "conditional_access" {
  source = "../../"

  break_glass_group_object_ids = values(module.emergency_access.group_object_ids)

  named_locations = {
    "${var.short} office ranges" = {
      ip = {
        # Documentation ranges (RFC 5737). Write your own egress ranges here.
        ip_ranges = ["203.0.113.0/24", "198.51.100.0/24"]
        trusted   = true
      }
    }

    "${var.short} permitted countries" = {
      country = { countries_and_regions = ["GB", "IE"] }
    }
  }

  # The built-in mfa control takes any second factor, a text message included. This takes only the
  # phishing-resistant methods.
  authentication_strength_policies = {
    "${var.short} phishing resistant" = {
      description          = "FIDO2, Windows Hello for Business or certificate-based authentication."
      allowed_combinations = ["fido2", "windowsHelloForBusiness", "x509CertificateMultiFactor"]
    }
  }

  conditional_access_policies = {
    # Only legacy authentication, so this can block every user: the older mail protocols, and every use of
    # Exchange ActiveSync. The sign-in logs show who still needs them before you enforce it.
    "block-legacy-authentication" = {
      display_name = "Block legacy authentication"

      conditions = {
        client_app_types = ["exchangeActiveSync", "other"]
        applications     = { included_applications = ["All"] }
        users            = { included_users = ["All"] }
      }

      grant_controls = { built_in_controls = ["block"] }
    }

    # An administrator without a phishing-resistant method is locked out as soon as this is enforced.
    "phishing-resistant-mfa-for-admins" = {
      display_name = "Require phishing-resistant MFA for privileged roles"

      conditions = {
        applications = { included_applications = ["All"] }
        users        = { included_roles = values(local.privileged_roles) }
      }

      grant_controls = { authentication_strength_key = "${var.short} phishing resistant" }
    }

    # MFA rather than a block: with a wrong office range, a block would keep everybody out.
    "mfa-outside-the-office" = {
      display_name = "Require MFA outside the office ranges"

      conditions = {
        applications = { included_applications = ["All"] }
        users        = { included_users = ["All"] }

        locations = {
          included_locations     = ["All"]
          excluded_location_keys = ["${var.short} office ranges"]
        }
      }

      grant_controls   = { built_in_controls = ["mfa"] }
      session_controls = { sign_in_frequency = 12, sign_in_frequency_period = "hours" }
    }

    "block-guests-from-other-countries" = {
      display_name = "Block guests outside the permitted countries"

      conditions = {
        applications = { included_applications = ["All"] }

        users = {
          included_guests_or_external_users = {
            # In the order in which Graph returns them, or every plan shows a change.
            guest_or_external_user_types = [
              "internalGuest",
              "b2bCollaborationGuest",
              "b2bCollaborationMember",
              "b2bDirectConnectUser",
              "otherExternalUser",
              "serviceProvider",
            ]
            external_tenants = { membership_kind = "all" }
          }
        }

        locations = {
          included_locations     = ["All"]
          excluded_location_keys = ["${var.short} permitted countries"]
        }
      }

      grant_controls = { built_in_controls = ["block"] }
    }
  }
}
```

## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.17.0, < 2.0.0 |
| <a name="requirement_azuread"></a> [azuread](#requirement\_azuread) | >= 3.9.0, < 4.0.0 |

## Providers

No providers.

## Modules

| Name | Source | Version |
| ---- | ------ | ------- |
| <a name="module_conditional_access"></a> [conditional\_access](#module\_conditional\_access) | ../../ | n/a |
| <a name="module_emergency_access"></a> [emergency\_access](#module\_emergency\_access) | libre-devops/group/azuread | ~> 4.0 |

## Resources

No resources.

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_short"></a> [short](#input\_short) | Infix: short product code used in resource names. | `string` | `"ldo"` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_authentication_strength_policy_ids"></a> [authentication\_strength\_policy\_ids](#output\_authentication\_strength\_policy\_ids) | Map of display name to authentication strength id. |
| <a name="output_break_glass_group_object_ids"></a> [break\_glass\_group\_object\_ids](#output\_break\_glass\_group\_object\_ids) | The emergency access group that every policy excludes. Add its members by hand. |
| <a name="output_conditional_access_policy_ids"></a> [conditional\_access\_policy\_ids](#output\_conditional\_access\_policy\_ids) | Map of policy key to object id. |
| <a name="output_enforced_policies"></a> [enforced\_policies](#output\_enforced\_policies) | Policies that block or challenge sign-ins. Empty in this example. |
| <a name="output_named_location_ids"></a> [named\_location\_ids](#output\_named\_location\_ids) | Map of display name to object id. |
| <a name="output_policy_excluded_groups"></a> [policy\_excluded\_groups](#output\_policy\_excluded\_groups) | The groups that each policy excludes. The first plan does not know them, because the group is made in the same run. |
| <a name="output_report_only_policies"></a> [report\_only\_policies](#output\_report\_only\_policies) | Policies that write to the sign-in logs and enforce nothing. |
<!-- END_TF_DOCS -->
