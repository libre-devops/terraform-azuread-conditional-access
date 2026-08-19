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

A break-glass group, two named locations, an authentication strength, and three policies covering the
shapes an estate actually uses.

**Read this before running it.** Conditional access is tenant scoped and security critical. Unlike
the other examples in this library, applying this one changes the security configuration of a real
tenant rather than creating disposable resources in a resource group.

What makes it safe to run:

- **Every policy is left in report-only**, the module's default. Report-only policies write what they
  *would* have done to the sign-in logs and affect nobody's access. `enforcement_acknowledged` is
  deliberately empty, so nothing here is enforced.
- A break-glass group is created and excluded from every policy automatically.

What to check anyway: that you are pointed at a test tenant, and that a destroy afterwards is
acceptable. `just e2e complete` does both.

The group's **members are deliberately not managed here**. An emergency access account provisioned by
the same pipeline that could lock you out is not an emergency access account.

Three details worth copying: the legacy-authentication block is safe as a tenant-wide block precisely
because `client_app_types` narrows it to protocols that cannot do modern authentication; the
privileged-role policy composes an authentication strength by **key** rather than by copying an id;
and the location-based policy **requires MFA rather than blocking**, because a
block-everything-except-a-location policy is the classic way to lock a tenant out when the location
turns out to be wrong.

Run it with `just e2e complete`, which applies the stack then always destroys it.

[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)
