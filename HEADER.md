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
