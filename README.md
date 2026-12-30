<div align="center">

<a href="https://libredevops.org">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
    <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="320">
  </picture>
</a>

# SIEMbiosis

Microsoft Sentinel, Microsoft Defender XDR and Splunk, sharing security data both ways. Small
Terraform stacks, built from the Libre DevOps modules.

[![CI](https://github.com/libre-devops/siembiosis/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/siembiosis/actions/workflows/ci.yml)
[![CodeQL](https://github.com/libre-devops/siembiosis/actions/workflows/codeql.yml/badge.svg)](https://github.com/libre-devops/siembiosis/actions/workflows/codeql.yml)
[![Terraform 1.17.3](https://img.shields.io/badge/terraform-1.17.3-7B42BC?logo=terraform&logoColor=white)](.terraform-version)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

</div>

---

SIEMbiosis is for teams that run Sentinel and Splunk side by side. Incidents and raw events go from Microsoft to
Splunk, and alerts and raw events go from Splunk to Sentinel. Each route signs in with a managed
identity where the products allow one.

> [!NOTE]
> All five routes have run in Azure, four of them from end to end with Splunk's own add-ons. On the
> fifth, raw Defender events reached the hub before the add-ons were there, and the add-on has since
> read the hub and found it empty: no event has been through both yet.
> [Proven so far](docs/design.md#proven-so-far) keeps the list.

## Routes

![Five routes. Three go from Microsoft to Splunk: incidents through Microsoft Graph, raw Defender events through an Event Hub, and Sentinel tables through a data export rule and Event Hubs. Two go from Splunk to Sentinel: alerts through a webhook and a Logic App, and events through files that a sender on the Splunk server reads.](docs/diagrams/export/siembiosis-Routes.svg)

| What moves | How it gets there | State |
| --- | --- | --- |
| Defender and Sentinel incidents, to Splunk | Splunk's add-on for Microsoft Security reads them from Microsoft Graph | Proven |
| Raw Defender events, to Splunk | Defender streams them to an Event Hub, and the same add-on reads it | Proven as far as the hub, and the add-on reads the hub. No event has been through both yet |
| Sentinel tables, to Splunk | A data export rule sends them to an Event Hub, and Splunk's add-on for Microsoft Cloud Services reads it | Proven |
| Splunk alerts, to Sentinel | Splunk's webhook calls a Logic App, which writes a row to `SplunkAlerts_CL`, and a rule raises the incident | Proven |
| Splunk events, to Sentinel | Splunk writes them to a folder, and Azure Monitor Agent or Vector sends them on to `SplunkEvents_CL` | Proven on Linux, with both |

Microsoft Sentinel on its own is enough for four of the five: it needs no Microsoft 365 E5 licence, and
Microsoft Graph hands over its incidents once the workspace is connected to the Defender portal. Raw
Defender events are the one route that needs a Defender product.

Splunk's side opens every connection. It pulls the first three routes and pushes the last two, and
nothing at Microsoft calls into Splunk. Either direction can be taken alone:

| `direction` | What moves | Stacks |
| --- | --- | --- |
| `pull` | Microsoft's incidents and events, into Splunk | 01, 03, 05, and 02 and 06 for a test server |
| `push` | Splunk's alerts and events, into Sentinel | 01, 04, 05, and 02 for a test server |
| `both`, the default | Both. Each SIEM sees what the other found, and neither changes what the other holds unless `sync_back` says so | All of them |

Splunk also follows what Microsoft Sentinel says of each incident. An app in Splunk keeps the status,
closing reason, severity and owner of every Sentinel incident in a lookup, `siembiosis_incidents`, so a
close or a new owner in Sentinel shows in Splunk a few minutes later. Sentinel leads and Splunk follows.

Both ways is an option, and never the default. With `./ldo-siem set sync_back true`, a change somebody
asks for in Splunk is made in Sentinel by a second Logic App, unless Sentinel has changed the incident
since Splunk last heard: then Sentinel's own change stands. [Sync](docs/design.md#sync) says how each
way works, and what is not built.

[docs/design.md](docs/design.md) covers each route: what signs in with what, what the Splunk team is
asked to do, and what changes in a private network.

## Stacks

| Stack | What it holds |
| --- | --- |
| [01-platform](stacks/01-platform/README.md) | The Sentinel workspace, the tables Splunk's alerts and events land in, and the endpoint they go through |
| [02-splunk](stacks/02-splunk/README.md) | A Splunk server to test against. Leave it out if you have Splunk |
| [03-to-splunk](stacks/03-to-splunk/README.md) | Incidents, Defender events and Sentinel tables on their way to Splunk |
| [04-to-sentinel](stacks/04-to-sentinel/README.md) | Splunk alerts and events on their way to Sentinel |
| [05-observability](stacks/05-observability/README.md) | Alerts that email you when a route goes quiet, or Splunk's certificate is about to expire |
| [06-splunk-addons](stacks/06-splunk-addons/README.md) | The add-ons on the test server, set up through a Bastion that is there only while it runs. Leave it out if you have Splunk |

![Six stacks in the order an apply takes them: 01-platform, 02-splunk, 03-to-splunk, 04-to-sentinel, 05-observability and 06-splunk-addons. The direction setting takes some of them: pull leaves out 04-to-sentinel, push leaves out 03-to-splunk and 06-splunk-addons, and both takes every stack. Sync, a push into Splunk and a pull by Sentinel are not built.](docs/diagrams/export/siembiosis-Stacks.svg)

A stack finds what another one built by its name, so no id or address is copied from one to the next. Keep
`short`, `loc` and the workspace the same in each.

## Check it

```sh
git clone https://github.com/libre-devops/siembiosis.git
cd siembiosis
just tools   # what is missing from your machine
just ci      # everything CI runs
```

`just ci` signs in to nothing and creates nothing. [just](https://just.systems) runs the checks, and
`just` on its own lists them.

Among them, `just policy` checks the [Terraform policies](policies/README.md) that hold the boundaries
between the two SIEMs: nothing calls into Splunk, Splunk only reads what it pulls, and what it pushes
to takes calls from Splunk alone. Each has tests, and CI proves that a test fails without it.

## Deploy it

You need an Azure subscription where you are Owner, since the later stacks assign roles, and a storage
account with a container for Terraform's state, on which you have Storage Blob Data Contributor.

`ldo-siem`, at the top of the repository, is the one command for the estate. It needs Python 3 and the
Azure CLI, and nothing is installed for it.

```sh
just update-ldo-pwsh   # the PowerShell module plan, apply and destroy run
az login
export TFSTATE_RESOURCE_GROUP=<resource group> TFSTATE_STORAGE_ACCOUNT=<account> TFSTATE_BLOB_CONTAINER=<container>
./ldo-siem set workspace_daily_quota_gb 1   # a daily cap in GB, for a test estate

./ldo-siem plan platform
./ldo-siem apply platform
./ldo-siem destroy all
```

It works in the `dev` workspace. To use another, say so: `./ldo-siem --workspace tst apply platform`,
or set `TF_WORKSPACE`.

Let one plan, apply or destroy finish before the next starts on the same machine, `certificate rotate`
and `retire` included, since both apply. Each opens the state account to the machine's address while it
runs and shuts it when it ends, so the first of two to finish would shut the second out.

`./ldo-siem apply all` takes every stack in order, and leaves out the Splunk server to test against
unless you ask for one. To have it, put Splunk's add-ons and your licence beside the stacks, where git
ignores them, and say so:

```sh
./ldo-siem set test_server_enabled true
./ldo-siem set accept_splunk_terms true   # you accept Splunk's General Terms
./ldo-siem apply all
```

That one apply builds the server, uploads the files, hands the certificate the server made to Microsoft,
puts Azure Monitor Agent on the server and sets up Splunk's add-ons, with nothing to do in between.
[02-splunk](stacks/02-splunk/README.md#use-it) says what each of those is, and how to do one by hand.

Then one command says whether it works. It sends an event and an alert from the server, waits for the
incident Microsoft Sentinel raises, and looks for that incident in Splunk:

```sh
./ldo-siem prove all
```

To take one direction alone, say so before the first apply. `./ldo-siem stacks` then shows what is left
out, and plan and apply leave it out too:

```sh
./ldo-siem set direction pull   # Microsoft to Splunk alone
./ldo-siem set direction push   # Splunk to Sentinel alone
./ldo-siem unset direction      # both
```

A change of direction removes nothing. Destroy the stack you no longer want by name, such as
`./ldo-siem destroy to-sentinel`.

`./ldo-siem set` keeps a setting in `dev.tfvars.json`, which git ignores, and every later plan and apply
runs with what is kept there. Keep each setting that way. Terraform takes away whatever an apply does
not give it, so a setting that lived in one shell is undone by the next apply from another: the tables
stop being sent, or Splunk loses its certificate. `./ldo-siem settings` lists what is kept, and
`./ldo-siem unset` drops one. A pipeline can give `TF_VAR_<name>` in its environment instead, which wins.

**From GitHub.** [Deploy](.github/workflows/deploy.yml) is the same apply as a button: Actions, Deploy,
Run workflow. It plans the stacks the `direction` takes, checks them as a workstation would, and applies
when you tick the box. It runs when someone starts it and at no other time. Keep the environment's
settings for it as a repository variable, `SIEMBIOSIS_SETTINGS_DEV` for `dev`, holding what
`dev.tfvars.json` holds. It shares Terraform's state with a workstation, and leaves the test server to
one, since Splunk's files are in no repository. Each stack carries two tags that say where it was
deployed from, so an apply from the other place changes those and nothing else.

## Look after it

Once the stacks are applied, the same command does what comes up afterwards. Each stack's README says
when you need one, and `./ldo-siem <command> --help` what it takes.

| Command | What it does |
| --- | --- |
| `./ldo-siem status` | Says whether each route still carries data, and what was found. It ends with 1 when something needs a look, so a schedule can run it |
| `./ldo-siem prove alerts`, `prove events` | Sends something marked through a route from Splunk, and waits for it in Sentinel |
| `./ldo-siem prove all` | With the test server: sends an event and an alert, waits for the incident, and finds it back in Splunk, brought by both add-ons. It ends with 1 unless every route carried the mark |
| `./ldo-siem prove sync` | With the test server: raises an incident in Sentinel, closes it there, and finds each state in Splunk's lookup. With `sync_back` it then asks Splunk for a change and finds it in Sentinel, and shows that Sentinel's own change stands where the two meet |
| `./ldo-siem set`, `unset`, `settings` | Keeps a setting for the environment, drops one, or lists them |
| `./ldo-siem plan`, `apply`, `destroy` | Runs Terraform over one stack, or all that the `direction` takes in order, with the settings kept. With the test server in use, `apply all` also uploads Splunk's files, keeps the server's certificate on its way through, and ends by setting up Splunk's add-ons on it |
| `./ldo-siem pipeline` | Prints the settings and the stacks for a run in GitHub Actions, as the Deploy workflow takes them |
| `./ldo-siem server upload` | Takes Splunk's add-ons and licence to the test server, and restarts Splunk when one changed |
| `./ldo-siem certificate rotate`, `retire`, `list` | Changes the certificate Splunk signs in with, with no gap |
| `./ldo-siem webhook show`, `rotate` | Prints the address Splunk posts its alerts to, or makes a new one and puts the old one out of use. `--for incidents` is the address `sync_back` builds |
| `./ldo-siem stream show`, `set`, `remove` | Turns Defender's stream of raw events on or off |
| `./ldo-siem hub read` | Reads an event hub the way Splunk would, and says what is in it |

[05-observability](stacks/05-observability/README.md) watches the same things all the time, and emails
you. `status` asks on demand, and needs no stack of its own.

## About

The checks and the way the stacks are laid out come from the
[Azure SOC Accelerator](https://github.com/libre-devops/azure-soc-accelerator), which turns Sentinel
incidents into tickets. [CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change, and
[SECURITY.md](SECURITY.md) how to report a vulnerability.

Splunk, Microsoft Sentinel and Microsoft Defender are trademarks of their owners. SIEMbiosis is
affiliated with neither company and contains no Splunk software: download the add-ons from Splunkbase
and bring your own licence.
