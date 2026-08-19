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
