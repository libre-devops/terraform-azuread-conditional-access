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
