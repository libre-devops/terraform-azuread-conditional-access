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

Conditional access as code, built so a bad apply cannot lock you out of your own tenant: break-glass
exclusions injected into every policy, report-only by default, and enforcement as a recorded
decision.

[![CI](https://github.com/libre-devops/terraform-azuread-conditional-access/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/terraform-azuread-conditional-access/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/libre-devops/terraform-azuread-conditional-access?sort=semver&label=release)](https://github.com/libre-devops/terraform-azuread-conditional-access/releases/latest)
[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)
[![License](https://img.shields.io/github/license/libre-devops/terraform-azuread-conditional-access)](./LICENSE)

---

## Overview

Conditional access is the containment lever for an identity incident, and it is also the only
configuration in a tenant that a single clean apply can use to deny everybody access to everything,
including the pipeline that applied it. Recovery from that is a support case.

Wrapping `azuread_conditional_access_policy` in a module is therefore not about saving keystrokes.
It is about making the two mistakes that cause lockouts structurally impossible.

### The two safety rails

**Break-glass exclusions are injected, not validated.** `break_glass_group_object_ids` is appended to
the excluded groups of every policy the module creates. Not checked for, not warned about: added.
You cannot forget it on the one policy where forgetting it matters. The exclusion is merged with
whatever the policy already excludes and deduplicated, so listing a break-glass group explicitly is
harmless. It is required as soon as any policy is declared, and the error says why.

**Report-only is the default.** `state` defaults to `enabledForReportingButNotEnforced`, so a new
policy writes what it would have done to the sign-in logs and affects nobody. Enforcement is the
deliberate act: set `state = "enabled"` and name the policy's key in `enforcement_acknowledged`, or a
check block reports it. That records who decided to start denying sign-ins, in the pull request that
did it, rather than leaving it to be inferred from a state field later.

### Composition, so no id is copied by hand

`grant_controls.authentication_strength_key` names a key in `authentication_strength_policies`, and
`conditions.locations.included_location_keys` / `excluded_location_keys` name keys in
`named_locations`. Both resolve to the object ids of resources this module created, which is what
orders them correctly without a hand-maintained `depends_on`. Cross-variable validation catches a key
that does not exist at plan time. The raw `included_locations` and `excluded_locations` lists still
take the literals `All` and `AllTrusted`, or ids from elsewhere.

### Shape rules enforced at plan

The Graph API rejects these and the provider does not, so without the module they fail at apply:
`included_applications` and `included_user_actions` together (or neither), a policy that includes
nobody, a policy with neither grant nor session controls, `grant_controls` with nothing to grant, and
a `block` control combined with any other control, which the API treats as a contradiction because
block is the whole decision.

### Three advisory checks

- **Unacknowledged enforcement.** A policy set to `enabled` whose key is not in
  `enforcement_acknowledged`.
- **Tenant-wide block.** `block` plus all applications plus all users **plus** a client app type
  covering interactive sign-in. That last clause is what makes the check worth having: Microsoft's
  recommended legacy-authentication block is block plus all applications plus all users, and it is
  safe precisely because `client_app_types` narrows it to `exchangeActiveSync` and `other`. Flagging
  that would flag the most standard policy in existence.
- **Broad trusted locations.** A trusted named location satisfies an except-from-a-trusted-location
  control, so the range is the size of the bypass. Warns above a /16.

There is deliberately **no** check for using the built-in `mfa` control instead of an authentication
strength. Preferring phishing-resistant methods is real advice, and it is on the
`authentication_strength_policies` variable, but requiring built-in MFA is a standard configuration
in most tenants and a check that fires on every plan for a normal setup teaches people to ignore
checks.

### Worth knowing

The conditional access API is rate limited to **one request per second**. Terraform backs off and
retries, but a large change set is slow rather than broken. Reduce `-parallelism` if it matters.

Using `conditions.applications.filter` or `conditions.devices.filter` requires the **Attribute
Definition Reader** role, which is not included in Global Administrator and must be assigned
separately.

## Usage

```hcl
module "conditional_access" {
  source  = "libre-devops/conditional-access/azuread"
  version = "~> 1.0"

  break_glass_group_object_ids = [azuread_group.break_glass.object_id]

  conditional_access_policies = {
    "block-legacy-authentication" = {
      conditions = {
        client_app_types = ["exchangeActiveSync", "other"]
        applications     = { included_applications = ["All"] }
        users            = { included_users = ["All"] }
      }

      grant_controls = {
        built_in_controls = ["block"]
      }
    }
  }
}
```

That policy deploys in report-only. To enforce it, set `state = "enabled"` on the policy and add
`enforcement_acknowledged = ["block-legacy-authentication"]`.

## Examples

- [`examples/minimal`](./examples/minimal) - one named location and no policies, which is inert and
  changes nobody's access.
- [`examples/complete`](./examples/complete) - a break-glass group, named locations, an
  authentication strength and three policies, **all left in report-only**. Read its README before
  running it: unlike the rest of this library it changes the security configuration of a real
  tenant rather than creating disposable resources in a resource group.

## Terraform policy

[`policies`](./policies) holds [Terraform policies](https://developer.hashicorp.com/terraform/policy) for
the resources this module manages. In an HCP Terraform or Terraform Enterprise policy set they check
every plan, whichever module or resource block a resource comes from.

| Policy | Resource | What it asks for |
|--------|----------|------------------|
| `emergency_access_excluded` | `azuread_conditional_access_policy` | Add the emergency access group to `excluded_groups`, or its accounts to `excluded_users`, in the users block, so that a mistake in the policy does not lock every administrator out of the tenant. Ignore this for a policy that can never apply to an administrator, such as one for guests. |
| `no_tenant_wide_block` | `azuread_conditional_access_policy` | Narrow this policy with `client_app_types` or another condition, because it blocks every user from every application. Ignore this if `insider_risk_levels` or `authentication_flow_transfer_methods` narrows it, or if you mean to block every location except the ones in `excluded_locations`. |
| `trusted_ranges_are_narrow` | `azuread_named_location` | Keep every range in the `ip_ranges` of a trusted location at /16 or narrower, because everybody inside it gets past a control that exempts trusted locations. |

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
just with `brew install just`, or `uv tool add rust-just` then `uv run just <recipe>`.

Run `just` to list recipes: `just update-ldo-pwsh` (install or force-update LibreDevOpsHelpers from
PSGallery), `just validate`, `just scan` (Trivy only), `just pwsh-analyze` (PSScriptAnalyzer only),
`just plan`, `just apply`, `just destroy`, `just e2e`, `just test`, `just policy` (the Terraform
policies and their tests; needs tfpolicy), and `just docs` (the plan/apply/destroy recipes mirror
the action, including the storage firewall dance; `just e2e` applies an example then always
destroys it, defaulting to `minimal`, so nothing is left running). Releasing is also `just`:
`just increment-release [patch|minor|major]` bumps, tags, and publishes a GitHub release, and the
Terraform Registry picks up the tag.

The test suite is plan-time and offline: `terraform init -backend=false && terraform test` needs no
credentials. Two runs apply rather than plan, because the ids they assert on are computed and so
unknowable at plan time; the provider is mocked, so those applies stay entirely local. Note that
`terraform test` treats a `check` block failure as a run failure, so the advisory checks cannot be
asserted from a passing run; they are exercised by hand against a deliberately broken configuration
when they change.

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
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.9.0, < 2.0.0 |
| <a name="requirement_azuread"></a> [azuread](#requirement\_azuread) | >= 3.0.0, < 4.0.0 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_azuread"></a> [azuread](#provider\_azuread) | >= 3.0.0, < 4.0.0 |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [azuread_authentication_strength_policy.this](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/resources/authentication_strength_policy) | resource |
| [azuread_conditional_access_policy.this](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/resources/conditional_access_policy) | resource |
| [azuread_named_location.this](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/resources/named_location) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_authentication_strength_policies"></a> [authentication\_strength\_policies](#input\_authentication\_strength\_policies) | Custom authentication strength policies, keyed by display name. An authentication strength is a<br/>named set of acceptable authentication method combinations, which a policy's grant control can<br/>demand instead of the blunt built-in mfa control.<br/><br/>Use it to require phishing-resistant methods (FIDO2, Windows Hello for Business, certificate<br/>based) rather than any second factor, which is what "require MFA" actually means and is why so<br/>many MFA policies survive an adversary-in-the-middle phish.<br/><br/>A policy in var.conditional\_access\_policies references one of these by its key through<br/>grant\_controls.authentication\_strength\_key, which is what wires the dependency without a<br/>hand-maintained depends\_on. | <pre>map(object({<br/>    allowed_combinations = set(string)<br/>    description          = optional(string)<br/>  }))</pre> | `{}` | no |
| <a name="input_break_glass_group_object_ids"></a> [break\_glass\_group\_object\_ids](#input\_break\_glass\_group\_object\_ids) | Object ids of the break-glass (emergency access) groups. The module appends these to the excluded<br/>groups of EVERY conditional access policy it creates.<br/><br/>This is the whole reason to use a module for conditional access rather than writing the resources<br/>directly. A policy that blocks or demands MFA of every user, applied to every application, will<br/>lock every administrator out of the tenant including the one running Terraform, and the recovery<br/>is a support case. Microsoft's guidance is to keep two cloud-only emergency accounts excluded<br/>from every policy; injecting the exclusion here means it cannot be forgotten on the one policy<br/>that matters.<br/><br/>The exclusion is added, never replaced: a policy may still list its own excluded\_groups and both<br/>sets apply.<br/><br/>Required whenever any policy is declared. Leave it empty only when the module is used for named<br/>locations or authentication strengths alone. | `list(string)` | `[]` | no |
| <a name="input_conditional_access_policies"></a> [conditional\_access\_policies](#input\_conditional\_access\_policies) | Conditional access policies, keyed by a handle that doubles as the display name unless<br/>display\_name is set.<br/><br/>state defaults to enabledForReportingButNotEnforced, NOT enabled. A conditional access policy is<br/>the one piece of configuration in a tenant that can deny everybody access to everything, so the<br/>safe state is the default and enforcement is the deliberate act. Run a policy in report-only,<br/>read the sign-in logs to see what it would have done, then enforce it.<br/><br/>Moving a policy to enabled also wants its key naming in var.enforcement\_acknowledged, otherwise a<br/>check block reports it. That records who decided to enforce, in the pull request that did it.<br/><br/>Composition, so no id is copied by hand:<br/>  - grant\_controls.authentication\_strength\_key names a key in var.authentication\_strength\_policies.<br/>  - conditions.locations.included\_location\_keys and excluded\_location\_keys name keys in<br/>    var.named\_locations. The raw included\_locations and excluded\_locations lists still take the<br/>    literals All and AllTrusted, or object ids of locations this module does not manage.<br/><br/>The break-glass groups are appended to conditions.users.excluded\_groups automatically. | <pre>map(object({<br/>    display_name = optional(string)<br/>    state        = optional(string, "enabledForReportingButNotEnforced")<br/><br/>    conditions = object({<br/>      client_app_types                     = optional(list(string), ["all"])<br/>      sign_in_risk_levels                  = optional(list(string))<br/>      user_risk_levels                     = optional(list(string))<br/>      service_principal_risk_levels        = optional(list(string))<br/>      insider_risk_levels                  = optional(string)<br/>      authentication_flow_transfer_methods = optional(set(string))<br/><br/>      applications = object({<br/>        included_applications = optional(list(string))<br/>        included_user_actions = optional(list(string))<br/>        excluded_applications = optional(list(string))<br/><br/>        filter = optional(object({<br/>          mode = string<br/>          rule = string<br/>        }))<br/>      })<br/><br/>      users = object({<br/>        included_users  = optional(list(string))<br/>        included_groups = optional(list(string))<br/>        included_roles  = optional(list(string))<br/><br/>        excluded_users  = optional(list(string), [])<br/>        excluded_groups = optional(list(string), [])<br/>        excluded_roles  = optional(list(string), [])<br/><br/>        included_guests_or_external_users = optional(list(object({<br/>          guest_or_external_user_types = list(string)<br/><br/>          external_tenants = optional(list(object({<br/>            membership_kind = string<br/>            members         = optional(list(string))<br/>          })), [])<br/>        })), [])<br/><br/>        excluded_guests_or_external_users = optional(list(object({<br/>          guest_or_external_user_types = list(string)<br/><br/>          external_tenants = optional(list(object({<br/>            membership_kind = string<br/>            members         = optional(list(string))<br/>          })), [])<br/>        })), [])<br/>      })<br/><br/>      platforms = optional(object({<br/>        included_platforms = list(string)<br/>        excluded_platforms = optional(list(string))<br/>      }))<br/><br/>      locations = optional(object({<br/>        included_locations     = optional(list(string), [])<br/>        excluded_locations     = optional(list(string), [])<br/>        included_location_keys = optional(list(string), [])<br/>        excluded_location_keys = optional(list(string), [])<br/>      }))<br/><br/>      devices = optional(object({<br/>        filter = object({<br/>          mode = string<br/>          rule = string<br/>        })<br/>      }))<br/><br/>      client_applications = optional(object({<br/>        included_service_principals = optional(list(string))<br/>        excluded_service_principals = optional(list(string))<br/><br/>        filter = optional(object({<br/>          mode = string<br/>          rule = string<br/>        }))<br/>      }))<br/>    })<br/><br/>    grant_controls = optional(object({<br/>      operator                          = optional(string, "OR")<br/>      built_in_controls                 = optional(list(string))<br/>      custom_authentication_factors     = optional(list(string))<br/>      terms_of_use                      = optional(list(string))<br/>      authentication_strength_key       = optional(string)<br/>      authentication_strength_policy_id = optional(string)<br/>    }))<br/><br/>    session_controls = optional(object({<br/>      application_enforced_restrictions_enabled = optional(bool)<br/>      cloud_app_security_policy                 = optional(string)<br/>      disable_resilience_defaults               = optional(bool)<br/>      persistent_browser_mode                   = optional(string)<br/>      sign_in_frequency                         = optional(number)<br/>      sign_in_frequency_authentication_type     = optional(string)<br/>      sign_in_frequency_interval                = optional(string)<br/>      sign_in_frequency_period                  = optional(string)<br/>    }))<br/>  }))</pre> | `{}` | no |
| <a name="input_enforcement_acknowledged"></a> [enforcement\_acknowledged](#input\_enforcement\_acknowledged) | Keys of the policies you have decided to ENFORCE, having already run them in report-only and read<br/>what they would have done.<br/><br/>A policy whose state is enabled but whose key is absent here is reported by a check block. The<br/>acknowledgement lives in code and gets reviewed in the pull request that enforces the policy, so<br/>the decision to start denying sign-ins is recorded next to the change that does it rather than<br/>inferred later from a state field. | `set(string)` | `[]` | no |
| <a name="input_named_locations"></a> [named\_locations](#input\_named\_locations) | Named locations, keyed by display name. Each is either an ip block or a country block, never<br/>both.<br/><br/>trusted on an ip location is load bearing: a trusted location satisfies the "require MFA except<br/>from a trusted location" shape, so anything inside it bypasses that control. Keep trusted ranges<br/>small and specific. A check block warns when a trusted range is broader than a /16.<br/><br/>Each CIDR prefix must be /8 or larger, which the API enforces. | <pre>map(object({<br/>    ip = optional(object({<br/>      ip_ranges = list(string)<br/>      trusted   = optional(bool, false)<br/>    }))<br/><br/>    country = optional(object({<br/>      countries_and_regions                 = list(string)<br/>      country_lookup_method                 = optional(string, "clientIpAddress")<br/>      include_unknown_countries_and_regions = optional(bool, false)<br/>    }))<br/>  }))</pre> | `{}` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_authentication_strength_policies"></a> [authentication\_strength\_policies](#output\_authentication\_strength\_policies) | The full authentication strength policy objects, keyed by display name. |
| <a name="output_authentication_strength_policy_ids"></a> [authentication\_strength\_policy\_ids](#output\_authentication\_strength\_policy\_ids) | Map of display name to policy id. |
| <a name="output_break_glass_group_object_ids"></a> [break\_glass\_group\_object\_ids](#output\_break\_glass\_group\_object\_ids) | The break-glass groups excluded from every policy this module created. Echoed back so a downstream check can assert the module was given the groups the estate expects, rather than an empty list. |
| <a name="output_conditional_access_policies"></a> [conditional\_access\_policies](#output\_conditional\_access\_policies) | The full conditional access policy objects, keyed by the caller's handle. |
| <a name="output_conditional_access_policy_ids"></a> [conditional\_access\_policy\_ids](#output\_conditional\_access\_policy\_ids) | Map of the caller's handle to the policy object id. |
| <a name="output_disabled_policies"></a> [disabled\_policies](#output\_disabled\_policies) | Policies deployed but switched off, sorted. |
| <a name="output_enforced_policies"></a> [enforced\_policies](#output\_enforced\_policies) | Policies currently in the enabled state, sorted. This is the line worth reviewing in a pull request, because everything here is denying or challenging real sign-ins. |
| <a name="output_named_location_ids"></a> [named\_location\_ids](#output\_named\_location\_ids) | Map of display name to object id. Pass one of these to another module, or into a policy this module does not manage. |
| <a name="output_named_locations"></a> [named\_locations](#output\_named\_locations) | The full named location objects, keyed by display name. |
| <a name="output_policy_excluded_groups"></a> [policy\_excluded\_groups](#output\_policy\_excluded\_groups) | The effective excluded groups per policy, after the break-glass groups are merged in. The answer to 'is this policy survivable', without reading the portal. |
| <a name="output_report_only_policies"></a> [report\_only\_policies](#output\_report\_only\_policies) | Policies in report-only, sorted. Each is writing to the sign-in logs without affecting access, which is where a policy should live until its impact has been read. |
| <a name="output_trusted_named_locations"></a> [trusted\_named\_locations](#output\_trusted\_named\_locations) | Named locations flagged trusted, sorted. Each one is a bypass for any except-from-trusted-location control, so it is worth asserting against. |
<!-- END_TF_DOCS -->
