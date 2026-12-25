<div align="center">

<a href="https://libredevops.org">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
    <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="320">
  </picture>
</a>

# siembiosis

Microsoft Sentinel, Microsoft Defender XDR and Splunk, sharing security data both ways. Small
Terraform stacks, built from the Libre DevOps modules.

[![CI](https://github.com/libre-devops/siembiosis/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/siembiosis/actions/workflows/ci.yml)
[![CodeQL](https://github.com/libre-devops/siembiosis/actions/workflows/codeql.yml/badge.svg)](https://github.com/libre-devops/siembiosis/actions/workflows/codeql.yml)
[![Terraform 1.17.3](https://img.shields.io/badge/terraform-1.17.3-7B42BC?logo=terraform&logoColor=white)](.terraform-version)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

</div>

---

For teams that run Sentinel and Splunk side by side. Incidents and raw events go from Microsoft to
Splunk, and alerts and raw events go from Splunk to Sentinel. Each route signs in with a managed
identity where the products allow one.

> [!NOTE]
> **Early days.** All five routes are written, and their tests pass with Azure mocked. Two of the four
> stacks have run in Azure, and nothing has run against Splunk yet.
> [Proven so far](docs/design.md#proven-so-far) keeps the list.

## Routes

![Five routes. Three go from Microsoft to Splunk: incidents through Microsoft Graph, raw Defender events through an Event Hub, and Sentinel tables through a data export rule and Event Hubs. Two go from Splunk to Sentinel: alerts through a webhook and a Logic App, and events through files that a sender on the Splunk server reads.](docs/diagrams/export/siembiosis-Routes.svg)

| What moves | How it gets there | State |
| --- | --- | --- |
| Defender and Sentinel incidents, to Splunk | Splunk's add-on for Microsoft Security reads them from Microsoft Graph | Sign-in proven, add-on still to try |
| Raw Defender events, to Splunk | Defender streams them to an Event Hub, and the same add-on reads it | Applied, no events through it yet |
| Sentinel tables, to Splunk | A data export rule sends them to an Event Hub, and Splunk's add-on for Microsoft Cloud Services reads it | Built, not applied yet |
| Splunk alerts, to Sentinel | Splunk's webhook calls a Logic App, which writes a row to `SplunkAlerts_CL`, and a rule raises the incident | Built, not applied yet |
| Splunk events, to Sentinel | Splunk writes them to a folder, and Azure Monitor Agent or Vector sends them on to `SplunkEvents_CL` | Built, not applied yet |

[docs/design.md](docs/design.md) covers each one: what signs in with what, what the Splunk team is
asked to do, and what changes in a private network.

## Stacks

| Stack | What it holds | State |
| --- | --- | --- |
| [01-platform](stacks/01-platform/README.md) | The Sentinel workspace, the tables Splunk's alerts and events land in, and the endpoint they go through | Built, not applied yet |
| [02-splunk](stacks/02-splunk/README.md) | A Splunk server to test against. Leave it out if you have Splunk | Applied, Splunk not started yet |
| [03-to-splunk](stacks/03-to-splunk/README.md) | Incidents, Defender events and Sentinel tables on their way to Splunk | Applied without the Sentinel tables |
| [04-to-sentinel](stacks/04-to-sentinel/README.md) | Splunk alerts and events on their way to Sentinel | Built, not applied yet |

## Check it

```sh
git clone https://github.com/libre-devops/siembiosis.git
cd siembiosis
just tools   # what is missing from your machine
just ci      # everything CI runs
```

`just ci` signs in to nothing and creates nothing. [just](https://just.systems) runs the recipes, and
`just` on its own lists them.

## Deploy it

You need an Azure subscription where you are Owner, since the later stacks assign roles, and a storage
account with a container for Terraform's state, on which you have Storage Blob Data Contributor.

```sh
just update-ldo-pwsh   # the PowerShell module plan, apply and destroy run
az login
export TFSTATE_RESOURCE_GROUP=<resource group> TFSTATE_STORAGE_ACCOUNT=<account> TFSTATE_BLOB_CONTAINER=<container>
export TF_VAR_workspace_daily_quota_gb=1   # a daily cap in GB, for a test estate

just plan platform
just apply platform
just destroy all
```

The recipes work in the `dev` workspace. To use another, put it before the recipe:
`just workspace=tst apply platform`.

## About

The checks and the way the stacks are laid out come from the
[Azure SOC Accelerator](https://github.com/libre-devops/azure-soc-accelerator), which turns Sentinel
incidents into tickets. [CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change, and
[SECURITY.md](SECURITY.md) how to report a vulnerability.

Splunk, Microsoft Sentinel and Microsoft Defender are trademarks of their owners. This project is
affiliated with neither company and contains no Splunk software: download the add-ons from Splunkbase
and bring your own licence.
