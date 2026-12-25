<!--
  Keep the title and badges OUTSIDE the centered <div>: the Terraform Registry's markdown renderer
  does not parse markdown inside an HTML block, so a # heading or [![badge]] in the div renders as
  literal text on the registry. Only the logo (HTML) goes in the div.
-->
<div align="center">
  <a href="https://libredevops.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
      <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="300">
    </picture>
  </a>
</div>

# Terraform Entra ID Conditional Access

Conditional Access policies for Entra ID, with the named locations and authentication strengths they use.
New policies start in report-only, and every policy for users excludes your emergency access groups.

[![CI](https://github.com/libre-devops/terraform-azuread-conditional-access/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/terraform-azuread-conditional-access/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/libre-devops/terraform-azuread-conditional-access?sort=semver&label=release)](https://github.com/libre-devops/terraform-azuread-conditional-access/releases/latest)
[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)
[![License](https://img.shields.io/github/license/libre-devops/terraform-azuread-conditional-access)](./LICENSE)

---

## Overview

One mistake in a Conditional Access policy can keep everybody out of a tenant, the administrators who could
undo it included. The module makes that mistake harder:

- **Emergency access groups.** Every policy for users excludes the groups in `break_glass_group_object_ids`,
  which is required as soon as there is such a policy.
- **Report-only by default.** A policy only writes to the sign-in logs what it would have done, until you set
  its `state` to `enabled`. There are [three exceptions](#report-only).
- **Refused at plan.** Many settings that Entra ID refuses, or that cannot mean what they say, fail the plan. The
  message says what to write instead.
- **Warnings.** [Five checks](#checks) point at what is allowed but risky.
- **Keys, not ids.** A policy names a location or a strength of the same call by its key.

## Usage

```hcl
module "conditional_access" {
  source  = "libre-devops/conditional-access/azuread"
  version = "~> 1.0"

  # Object ids of your emergency access groups. examples/complete makes one with libre-devops/group/azuread.
  break_glass_group_object_ids = values(module.emergency_access.group_object_ids)

  conditional_access_policies = {
    "block-legacy-authentication" = {
      conditions = {
        client_app_types = ["exchangeActiveSync", "other"]
        applications     = { included_applications = ["All"] }
        users            = { included_users = ["All"] }
      }

      grant_controls = { built_in_controls = ["block"] }
    }
  }
}
```

This policy is in report-only. When the sign-in logs show what you expect, enforce it: set `state = "enabled"` on
the policy, and `enforcement_acknowledged = ["block-legacy-authentication"]` on the module.

## Emergency access

Every policy for users excludes the groups you give. The module does not check that they exist, that they hold at
least two cloud-only accounts, or that these can still sign in, so it cannot rule out a lockout.
[Test the accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access)
at least every 90 days.

A policy for users
[does not block service principals](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-mfa-strength#user-exclusions),
so a pipeline that signs in as one can still undo it. A policy with `client_applications` can block the pipeline, and
no group protects it there. Exclude it by the object id that Entra ID shows for it under Enterprise apps, not under
App registrations:

```hcl
client_applications = {
  included_service_principals = ["ServicePrincipalsInMyTenant"]
  excluded_service_principals = ["<object id>"]
}
```

## Report-only

[Report-only](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only)
enforces nothing. Three kinds of policy still behave differently in it:

- **User actions**: the policy is not evaluated.
- **Compliant device**: people on macOS, iOS and Android can be asked for a certificate again and again. Exclude
  those platforms until you enforce the policy.
- **[GPS location](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network)**:
  people are asked to share where they are, and can be blocked when they do not.

## Checks

They warn and never stop a run:

| Check | Warns about |
|-------|-------------|
| `enforcement_is_acknowledged` | A policy with `state = "enabled"` whose key is not in `enforcement_acknowledged` |
| `acknowledged_policies_exist` | A key in `enforcement_acknowledged` that names no policy |
| `tenant_wide_block_is_intentional` | A block of every user and application that nothing narrows. Excluding a few locations does not narrow it: one wrong range locks the tenant out. Quiet once the key is in `enforcement_acknowledged` |
| `service_principal_block_is_intentional` | A block of every service principal, which can stop the pipelines that run Terraform. Quiet once the key is in `enforcement_acknowledged` |
| `exempt_ranges_are_narrow` | A range wider than /16 (IPv4) or /32 (IPv6) in a location that is trusted, or that a policy excludes by key |

## Before you apply

- **Security defaults have to be off before you enforce a policy.** While they are on, Entra ID takes only policies
  in report-only, and answers an enforced one with a 400. Once
  [they are off](https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults), nothing asks for MFA until
  you enforce the policies that replace them, so do both in the same change window.
- **Read the planned policy.** Terraform drops an attribute it does not know without an error, so a misspelt
  condition is only missing from the plan.
- **Use `-parallelism=2`** for plan and apply with more than a few policies and locations. The API takes
  [one request a second](https://learn.microsoft.com/en-us/graph/throttling-limits#identity-protection-and-conditional-access-service-limits)
  for the whole tenant. After a `429`, look in the tenant for the policies and locations that the apply was making,
  and import the ones that are there before the next apply.
- **Rename a key with a `moved` block**, or Terraform deletes the policy and makes a new one. A location or a strength
  needs one only when a policy outside this configuration uses it: Terraform moves its own policies to the new one
  before the old one goes. A deleted policy or location can be
  [restored for 30 days](https://learn.microsoft.com/en-us/entra/architecture/recover-from-deletions).
- **A policy that gains or loses certain settings is made again**, the new one before the old one goes. It is
  enforced all the time, and gets another object id. The settings are an application filter, `client_applications`,
  `insider_risk_levels`, an authentication strength, `persistent_browser_mode` and a sign-in frequency. An update
  cannot take these out: Entra ID keeps them, and
  [every plan shows the removal again](https://github.com/hashicorp/terraform-provider-azuread/issues/1995).
- **What Terraform did not put there needs `-replace`.** The same settings, added in the portal, stay when you apply.
  Make the policy again:
  `terraform apply -replace='module.conditional_access.azuread_conditional_access_policy.this["<key>"]'`
- **New first, old last** also holds for the resources that a policy or a location reads. One with a fixed name, such
  as the public IP address of an office, then cannot be replaced, because its name is still taken.
- **An imported policy becomes what you write.** Without `state` that is report-only, so a policy that protects the
  tenant today stops doing so. Write its state, display name and exclusions first. The plan should then add the
  emergency access groups and change nothing else.

A key that was renamed, and a policy that is already in the tenant:

```hcl
moved {
  from = module.conditional_access.azuread_conditional_access_policy.this["mfa"]
  to   = module.conditional_access.azuread_conditional_access_policy.this["mfa-for-everybody"]
}

import {
  to = module.conditional_access.azuread_conditional_access_policy.this["compliant-devices"]
  id = "/identity/conditionalAccess/policies/<object id>"
}
```

## Permissions, roles and licences

| For | Permission or role | Licence |
|-----|--------------------|---------|
| Policies, locations and strengths | Application permissions `Policy.ReadWrite.ConditionalAccess` and `Policy.Read.All`, or for a person the role Conditional Access Administrator | Entra ID P1 |
| `filter` in `applications` or `client_applications` | Also the role Attribute Definition Reader, which Global Administrator does not include | |
| `sign_in_risk_levels`, `user_risk_levels` | | Entra ID P2 |
| `client_applications` | | Workload Identities Premium |
| `insider_risk_levels` | | Microsoft Purview, with [adaptive protection](https://learn.microsoft.com/en-us/purview/insider-risk-management-adaptive-protection) on |
| An emergency access group that is assignable to roles | Application permissions `Group.ReadWrite.All` and `RoleManagement.ReadWrite.Directory`, or for a person the role Privileged Role Administrator | Entra ID P1 |

A person who signs in with the Azure CLI cannot make an authentication strength, whatever their role, because
[the Azure CLI does not get the permission](https://github.com/Azure/azure-cli/issues/33062). Use a service principal or
a managed identity for that. Policies and locations do work.

## Examples

- [`examples/minimal`](./examples/minimal) - one named location and no policies, which changes nobody's sign-in.
- [`examples/complete`](./examples/complete) - an emergency access group, two named locations, an authentication
  strength and four policies in report-only. It changes a tenant's Conditional Access, so read its README first.

## Terraform policy

[`policies`](./policies) holds [Terraform policies](https://developer.hashicorp.com/terraform/policy) for
the resources this module manages. In an HCP Terraform or Terraform Enterprise policy set they check
every plan, whichever module or resource block a resource comes from.

| Policy | Resource | What it asks for |
|--------|----------|------------------|
| `emergency_access_excluded` | `azuread_conditional_access_policy` | Add the emergency access group to `excluded_groups`, or its accounts to `excluded_users`, in the users block, so that a mistake in the policy does not lock every administrator out of the tenant. Ignore this for a policy that can never apply to an administrator, such as one for guests. |
| `no_tenant_wide_block` | `azuread_conditional_access_policy` | Narrow this policy with `client_app_types` or another condition, because it blocks every user from every application. Ignore this if you mean to block every location except the ones in `excluded_locations`. |
| `trusted_ranges_are_narrow` | `azuread_named_location` | Keep every IPv4 range in the `ip_ranges` of a trusted location at /16 or narrower, and every IPv6 range at /32 or narrower, because everybody inside it gets past a control that exempts trusted locations. |

They warn and never stop a run, and the module works the same without them. To use them, copy the
folder at a release tag into the repository behind your policy set, and raise `enforcement_level` on
the ones that should stop a run. They need Terraform 1.17 or later. `just policy` checks them with
[`tfpolicy`](https://developer.hashicorp.com/terraform/policy/install), and the
[Terraform policy standards](https://libredevops.org/docs/documents/terraform-policy-standards) say how
they are written.

## Developing

Local work needs **PowerShell 7+** and **[`just`](https://github.com/casey/just)**, because the recipes
wrap the [LibreDevOpsHelpers](https://www.powershellgallery.com/packages/LibreDevOpsHelpers)
PowerShell module (the same engine the `libre-devops/terraform-azure` action runs in CI). Install
just with `brew install just` or `uv tool install rust-just`.

Run `just` to list recipes: `just update-ldo-pwsh` (install or force-update LibreDevOpsHelpers from
PSGallery), `just validate`, `just scan` (Trivy only), `just pwsh-analyze` (PSScriptAnalyzer only),
`just schema-coverage` (every provider argument and block exposed; needs uv), `just plan`,
`just apply`, `just destroy`, `just e2e`, `just test`, `just policy` (the Terraform policies and
their tests; needs tfpolicy), and `just docs` (the plan/apply/destroy recipes mirror the action,
including the storage firewall dance; `just e2e` applies an example then always destroys it,
defaulting to `minimal`, so nothing is left running). Releasing is also `just`:
`just increment-release [patch|minor|major]` bumps, tags, and publishes a GitHub release, and the
Terraform Registry picks up the tag.

## Security scan exceptions

This module is scanned with [Trivy](https://github.com/aquasecurity/trivy); HIGH and CRITICAL
findings fail the build. Any waiver is a deliberate, reviewed decision, never a way to quiet a
finding that should be fixed. Waivers live in [`.trivyignore.yaml`](./.trivyignore.yaml) (the
machine-applied source of truth, passed to Trivy with `--ignorefile`) and are mirrored in the table
below so the reason is auditable.

| Trivy ID | Resource | Finding | Justification |
|----------|----------|---------|---------------|
| _None_   |          |         |               |

To add an exception: add an entry to `.trivyignore.yaml` (`id`, optional `paths` to scope it, and a
`statement` recording why), then add a matching row here. Where the finding is out of this module's
scope, point the justification at the Libre DevOps module that does address it (for example the
private-endpoint module). Both the file and this table are reviewed in the pull request.

## Reference

The Requirements, Providers, Inputs, Outputs, and Resources below are generated by `terraform-docs`.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.17.0, < 2.0.0 |
| <a name="requirement_azuread"></a> [azuread](#requirement\_azuread) | >= 3.9.0, < 4.0.0 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_azuread"></a> [azuread](#provider\_azuread) | >= 3.9.0, < 4.0.0 |
| <a name="provider_terraform"></a> [terraform](#provider\_terraform) | n/a |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [azuread_authentication_strength_policy.this](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/resources/authentication_strength_policy) | resource |
| [azuread_conditional_access_policy.this](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/resources/conditional_access_policy) | resource |
| [azuread_named_location.this](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/resources/named_location) | resource |
| [terraform_data.policy_settings](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_authentication_strength_policies"></a> [authentication\_strength\_policies](#input\_authentication\_strength\_policies) | Custom authentication strengths, keyed by display name: the combinations of sign-in methods that are<br/>good enough. The built-in mfa control accepts any second factor, a strength can ask for<br/>phishing-resistant ones only, such as fido2, windowsHelloForBusiness and x509CertificateMultiFactor.<br/><br/>A policy uses one through its key, in grant\_controls.authentication\_strength\_key. | <pre>map(object({<br/>    allowed_combinations = set(string)<br/>    description          = optional(string)<br/>  }))</pre> | `{}` | no |
| <a name="input_break_glass_group_object_ids"></a> [break\_glass\_group\_object\_ids](#input\_break\_glass\_group\_object\_ids) | Object ids of the emergency access (break-glass) groups. The module adds them to the excluded groups<br/>of every policy for users, next to what the policy excludes itself. Required as soon as there is such<br/>a policy. A policy with client\_applications is for workload identities, which a group does not<br/>protect, so they are left out there.<br/><br/>The module does not check that a group exists, that it holds at least two cloud-only accounts, or that<br/>those can still sign in. Test them at least every 90 days:<br/>https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access | `list(string)` | `[]` | no |
| <a name="input_conditional_access_policies"></a> [conditional\_access\_policies](#input\_conditional\_access\_policies) | Conditional access policies, keyed by a handle that is also the display name unless display\_name is set.<br/><br/>state is report-only (enabledForReportingButNotEnforced) unless you say otherwise: the policy writes what<br/>it would have done to the sign-in logs and enforces nothing. There are three exceptions. Report-only<br/>does not evaluate a policy on user actions. One that asks for a compliant device can keep asking<br/>people on macOS, iOS and Android to pick a certificate. One that uses a GPS location asks people to<br/>share where they are, and can block those who do not. Set state to enabled to enforce a policy, and<br/>name its key in enforcement\_acknowledged.<br/><br/>Users and groups take object ids, roles take role template ids, applications take client ids, and service<br/>principals take the object id of the enterprise application, not the one of the app registration.<br/><br/>conditions:<br/>  - locations: included\_location\_keys and excluded\_location\_keys take keys of named\_locations.<br/>    included\_locations and excluded\_locations take All, AllTrusted or ids of other locations.<br/>  - applications.filter: with mode include, leave included\_applications out. Next to All, the filter<br/>    may be ignored: https://github.com/hashicorp/terraform-provider-azuread/issues/1882<br/>  - included\_guests\_or\_external\_users and excluded\_guests\_or\_external\_users: external\_tenants means every<br/>    organisation, unless you give membership\_kind enumerated and members. Write the types in the order in<br/>    which Graph returns them, or every plan shows a change: internalGuest, b2bCollaborationGuest,<br/>    b2bCollaborationMember, b2bDirectConnectUser, otherExternalUser, serviceProvider<br/>    (https://github.com/hashicorp/terraform-provider-azuread/issues/1794).<br/>  - client\_applications: a policy for workload identities. It can only block, and its users are ["None"].<br/><br/>grant\_controls:<br/>  - operator: AND asks for all the controls, OR for one of them. A policy with more than one control has<br/>    to say which. With one control the module sends OR.<br/>  - authentication\_strength\_key takes a key of authentication\_strength\_policies.<br/>    authentication\_strength\_policy\_id takes any other strength, as<br/>    /policies/authenticationStrengthPolicies/00000000-0000-0000-0000-000000000000.<br/>  - approvedApplication is retired: since 30 June 2026 Entra ID takes no new or changed policy with it. | <pre>map(object({<br/>    display_name = optional(string)<br/>    state        = optional(string, "enabledForReportingButNotEnforced")<br/><br/>    conditions = object({<br/>      client_app_types                     = optional(list(string), ["all"])<br/>      sign_in_risk_levels                  = optional(list(string), [])<br/>      user_risk_levels                     = optional(list(string), [])<br/>      service_principal_risk_levels        = optional(list(string), [])<br/>      insider_risk_levels                  = optional(string)<br/>      authentication_flow_transfer_methods = optional(set(string), [])<br/><br/>      applications = object({<br/>        included_applications = optional(list(string), [])<br/>        included_user_actions = optional(list(string), [])<br/>        excluded_applications = optional(list(string), [])<br/><br/>        filter = optional(object({<br/>          mode = string<br/>          rule = string<br/>        }))<br/>      })<br/><br/>      users = object({<br/>        included_users  = optional(list(string), [])<br/>        included_groups = optional(list(string), [])<br/>        included_roles  = optional(list(string), [])<br/><br/>        excluded_users  = optional(list(string), [])<br/>        excluded_groups = optional(list(string), [])<br/>        excluded_roles  = optional(list(string), [])<br/><br/>        included_guests_or_external_users = optional(object({<br/>          guest_or_external_user_types = list(string)<br/><br/>          external_tenants = optional(object({<br/>            membership_kind = optional(string, "all")<br/>            members         = optional(list(string), [])<br/>          }), {})<br/>        }))<br/><br/>        excluded_guests_or_external_users = optional(object({<br/>          guest_or_external_user_types = list(string)<br/><br/>          external_tenants = optional(object({<br/>            membership_kind = optional(string, "all")<br/>            members         = optional(list(string), [])<br/>          }), {})<br/>        }))<br/>      })<br/><br/>      platforms = optional(object({<br/>        included_platforms = list(string)<br/>        excluded_platforms = optional(list(string), [])<br/>      }))<br/><br/>      locations = optional(object({<br/>        included_locations     = optional(list(string), [])<br/>        excluded_locations     = optional(list(string), [])<br/>        included_location_keys = optional(list(string), [])<br/>        excluded_location_keys = optional(list(string), [])<br/>      }))<br/><br/>      devices = optional(object({<br/>        filter = object({<br/>          mode = string<br/>          rule = string<br/>        })<br/>      }))<br/><br/>      client_applications = optional(object({<br/>        included_service_principals = optional(list(string), [])<br/>        excluded_service_principals = optional(list(string), [])<br/><br/>        filter = optional(object({<br/>          mode = string<br/>          rule = string<br/>        }))<br/>      }))<br/>    })<br/><br/>    grant_controls = optional(object({<br/>      operator                          = optional(string)<br/>      built_in_controls                 = optional(list(string), [])<br/>      custom_authentication_factors     = optional(list(string), [])<br/>      terms_of_use                      = optional(list(string), [])<br/>      authentication_strength_key       = optional(string)<br/>      authentication_strength_policy_id = optional(string)<br/>    }))<br/><br/>    session_controls = optional(object({<br/>      application_enforced_restrictions_enabled = optional(bool, false)<br/>      cloud_app_security_policy                 = optional(string)<br/>      disable_resilience_defaults               = optional(bool, false)<br/>      persistent_browser_mode                   = optional(string)<br/>      sign_in_frequency                         = optional(number)<br/>      sign_in_frequency_authentication_type     = optional(string)<br/>      sign_in_frequency_interval                = optional(string)<br/>      sign_in_frequency_period                  = optional(string)<br/>    }))<br/>  }))</pre> | `{}` | no |
| <a name="input_enforcement_acknowledged"></a> [enforcement\_acknowledged](#input\_enforcement\_acknowledged) | Keys of the policies you have decided to enforce, after reading what they did in report-only. A check<br/>warns about a policy with state enabled that is not named here, so that the decision is written down in<br/>the change that starts to block people. The checks on wide blocks leave the policies named here alone. | `set(string)` | `[]` | no |
| <a name="input_named_locations"></a> [named\_locations](#input\_named\_locations) | Named locations, keyed by display name. Each has either an ip block or a country block.<br/><br/>ip\_ranges are IPv4 or IPv6 ranges in CIDR notation, with a prefix length of 9 or more. With trusted,<br/>a policy that excludes AllTrusted lets everybody inside those ranges past, so keep them narrow.<br/><br/>countries\_and\_regions are two-letter codes in capitals. With country\_lookup\_method =<br/>"authenticatorAppGps", people are asked to share their location, in a report-only policy too.<br/><br/>Entra ID allows 195 named locations with IP ranges, and 2000 ranges in each:<br/>https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network | <pre>map(object({<br/>    ip = optional(object({<br/>      ip_ranges = list(string)<br/>      trusted   = optional(bool, false)<br/>    }))<br/><br/>    country = optional(object({<br/>      countries_and_regions                 = list(string)<br/>      country_lookup_method                 = optional(string, "clientIpAddress")<br/>      include_unknown_countries_and_regions = optional(bool, false)<br/>    }))<br/>  }))</pre> | `{}` | no |
| <a name="input_timeouts"></a> [timeouts](#input\_timeouts) | Timeouts for every resource of the module, as Go durations such as 5m. Unset keys use the provider's defaults. | <pre>object({<br/>    create = optional(string)<br/>    delete = optional(string)<br/>    read   = optional(string)<br/>    update = optional(string)<br/>  })</pre> | `{}` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_authentication_strength_policies"></a> [authentication\_strength\_policies](#output\_authentication\_strength\_policies) | The authentication strengths, keyed by display name. |
| <a name="output_authentication_strength_policy_ids"></a> [authentication\_strength\_policy\_ids](#output\_authentication\_strength\_policy\_ids) | Map of display name to id, in the form authentication\_strength\_policy\_id takes. |
| <a name="output_break_glass_group_object_ids"></a> [break\_glass\_group\_object\_ids](#output\_break\_glass\_group\_object\_ids) | The emergency access groups given to the module, which every policy for users excludes. |
| <a name="output_conditional_access_policies"></a> [conditional\_access\_policies](#output\_conditional\_access\_policies) | The conditional access policies, keyed as in conditional\_access\_policies. |
| <a name="output_conditional_access_policy_ids"></a> [conditional\_access\_policy\_ids](#output\_conditional\_access\_policy\_ids) | Map of policy key to object id. |
| <a name="output_disabled_policies"></a> [disabled\_policies](#output\_disabled\_policies) | Keys of the policies with state disabled, sorted. |
| <a name="output_enforced_policies"></a> [enforced\_policies](#output\_enforced\_policies) | Keys of the policies with state enabled, sorted. These block or challenge real sign-ins, so read this list in a pull request. |
| <a name="output_named_location_ids"></a> [named\_location\_ids](#output\_named\_location\_ids) | Map of display name to object id, for a policy elsewhere. |
| <a name="output_named_locations"></a> [named\_locations](#output\_named\_locations) | The named locations, keyed by display name. |
| <a name="output_policy_excluded_groups"></a> [policy\_excluded\_groups](#output\_policy\_excluded\_groups) | The groups that each policy excludes, the emergency access groups included, except in a policy for workload identities. Known after the apply when one of the groups is created in the same run. |
| <a name="output_report_only_policies"></a> [report\_only\_policies](#output\_report\_only\_policies) | Keys of the policies in report-only, sorted. They write to the sign-in logs and enforce nothing. Report-only does not evaluate a policy on user actions, and people can still be prompted by one that asks for a compliant device or uses a GPS location. |
| <a name="output_trusted_named_locations"></a> [trusted\_named\_locations](#output\_trusted\_named\_locations) | Names of the trusted locations, sorted. A policy that excludes AllTrusted lets everybody inside them past. |
<!-- END_TF_DOCS -->
