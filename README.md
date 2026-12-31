<div align="center">

<a href="https://libredevops.org">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
    <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="320">
  </picture>
</a>

# SIEMbiosis

A reference architecture for bringing other SIEMs and log sources into Microsoft Sentinel, built as
small Terraform stacks from the Libre DevOps modules. Clone it, point it at a subscription and apply it.

[![CI](https://github.com/libre-devops/siembiosis/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/siembiosis/actions/workflows/ci.yml)
[![CodeQL](https://github.com/libre-devops/siembiosis/actions/workflows/codeql.yml/badge.svg)](https://github.com/libre-devops/siembiosis/actions/workflows/codeql.yml)
[![Terraform 1.17.3](https://img.shields.io/badge/terraform-1.17.3-7B42BC?logo=terraform&logoColor=white)](.terraform-version)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

</div>

---

SIEMbiosis is for organisations that make Microsoft Sentinel their SIEM and hold security data
somewhere else as well: in another SIEM, or in a log source that Sentinel does not collect by itself.
Microsoft Sentinel is the destination. Terraform deploys the Azure resources that bring a source's data
into the workspace, and nothing flows back to the source.

Splunk is the first source, and the one exception to that direction. Splunk is ubiquitous, and an
organisation that adopts Microsoft Sentinel usually keeps Splunk in service beside it. SIEMbiosis
therefore also carries Microsoft's incidents and raw events to Splunk, and keeps the state of each
incident synchronised between the two. Splunk uses its own supported add-ons, every connection is
outbound from Splunk's network, and each route authenticates with a managed identity where the products
support one. Each stack is small enough to read and is composed from the published Libre DevOps
modules.

AWS is the second source, and shows both methods a source can use. With pull, Microsoft Sentinel
fetches CloudTrail's log files from a bucket. With push, a function in AWS sends GuardDuty's findings
as they are raised. Neither stores a secret in the other cloud.

---

## Quick start

Try it in a non-production subscription first. You need:

- An Azure subscription where you are Owner, because the later stacks create role assignments.
- A storage account for Terraform state, with a blob container, on which you have Storage Blob Data
  Contributor.
- Terraform 1.17.3, [just](https://just.systems), the Azure CLI, PowerShell 7 and Python 3. `just tools`
  reports anything missing.
- For the optional test server, Splunk's two add-ons from Splunkbase and a Splunk licence, placed at the
  top of the repository, where git ignores them. [02-splunk](stacks/02-splunk/README.md#prerequisites)
  lists the files.

Then run:

```sh
# 1. Clone the repository and run every check CI runs. This signs in to nothing and creates nothing
git clone https://github.com/libre-devops/siembiosis.git
cd siembiosis
just tools && just ci

# 2. Sign in and set the state location
just update-ldo-pwsh   # the PowerShell module that plan, apply and destroy use
az login
export TFSTATE_RESOURCE_GROUP=<resource group> TFSTATE_STORAGE_ACCOUNT=<account> TFSTATE_BLOB_CONTAINER=<container>

# 3. Settings for the environment, kept in dev.tfvars.json, which git ignores
./ldo-siem set workspace_daily_quota_gb 1   # daily ingestion cap for the workspace, in GB
./ldo-siem set test_server_enabled true     # optional: a Splunk server to test against
./ldo-siem set accept_splunk_terms true     # with the test server: you accept Splunk's General Terms

# 4. Deploy every stack in order
./ldo-siem apply all

# 5. Test it, with the test server: an event and an alert leave Splunk, Microsoft Sentinel raises an
#    incident, and the incident is found in Splunk
./ldo-siem prove all

# 6. Remove it when you are done
./ldo-siem destroy all
```

To add AWS as a source, sign in to AWS as well and run `./ldo-siem set aws_method both` before the
apply. [07-aws-to-sentinel](stacks/07-aws-to-sentinel/README.md#prerequisites) lists what the account
needs.

Commands run in the `dev` workspace by default. To use another, name it, as in
`./ldo-siem --workspace tst apply all`, or set `TF_WORKSPACE`.

With the test server, the one apply builds the server, uploads Splunk's files, registers the certificate
the server generated with Microsoft Entra ID, installs Azure Monitor Agent and configures Splunk's
add-ons, with no manual step in between. Allow about 45 minutes for the first apply. Without the test
server, the Splunk team completes the Splunk side: the steps are in
[03-to-splunk](stacks/03-to-splunk/README.md) and [04-to-sentinel](stacks/04-to-sentinel/README.md).

## How it works

A source's data reaches Microsoft Sentinel over a route that Terraform deploys. Splunk has five routes:
two carry its alerts and events into Microsoft Sentinel, as any source's do, and three carry Microsoft's
data to Splunk.

![Five routes. Two go from Splunk into Microsoft Sentinel: alerts through a webhook and a Logic App, and events through files that an agent on the Splunk server reads. Three go from Microsoft to Splunk: Sentinel tables through a data export rule and Event Hubs, raw Defender events through an Event Hub, and incidents through Microsoft Graph.](docs/diagrams/export/siembiosis-Routes.svg)

| | Route | How it works |
| --- | --- | --- |
| 1 | Splunk alerts, into Sentinel | Splunk's webhook alert action calls a Logic App, which writes a row to `SplunkAlerts_CL`, and an analytics rule raises the incident |
| 2 | Splunk events, into Sentinel | Splunk writes the events you select to a folder, and Azure Monitor Agent or Vector sends them to `SplunkEvents_CL` |
| 3 | Sentinel tables, to Splunk | A data export rule sends the tables you list to an Event Hub, and the Splunk Add-on for Microsoft Cloud Services reads it |
| 4 | Raw Defender events, to Splunk | Defender XDR streams its advanced hunting tables to an Event Hub, and the Splunk Add-on for Microsoft Security reads it |
| 5 | Defender and Sentinel incidents, to Splunk | The same add-on polls Microsoft Graph. Microsoft Sentinel's incidents are included once the workspace is connected to the Defender portal |

AWS has two routes, both into Microsoft Sentinel, and one for each method a source can use:

| Method | Route | How it works |
| --- | --- | --- |
| Pull | CloudTrail events, into Sentinel | A trail writes log files to a bucket, the bucket tells a queue of each one, and Microsoft Sentinel's own connector reads the queue and fetches the file into `AWSCloudTrail` |
| Push | GuardDuty findings, into Sentinel | An EventBridge rule hands each finding to a function, which signs in to Microsoft with a token AWS issues for it and posts the finding to a data collection rule, which writes `AWSGuardDuty` |

![Two routes from AWS into Microsoft Sentinel. Pull: CloudTrail writes log files to an S3 bucket, the bucket notifies an SQS queue, and Microsoft Sentinel's connector reads the queue and fetches each file into the table AWSCloudTrail, signing in to AWS as a role through Microsoft's identity provider. Push: GuardDuty puts a finding on EventBridge, a rule invokes a Lambda function, and the function exchanges a token from AWS for one from Microsoft Entra ID and posts the finding to a data collection rule, which writes the table AWSGuardDuty.](docs/diagrams/export/siembiosis-AWS.svg)

Microsoft Sentinel alone is sufficient for four of Splunk's five routes. It needs no Microsoft 365 E5
licence, and Microsoft Graph returns its incidents once the workspace is connected to the Defender
portal. Raw Defender events are the one route that requires a Defender product.

| Document | Covers |
| --- | --- |
| [docs/design.md](docs/design.md) | The full design: each route, the connection model, incident synchronisation, authentication, private networking, loop prevention, monitoring and validation |
| [01-platform](stacks/01-platform/README.md) | The Sentinel workspace, the custom tables and the data collection endpoint |
| [03-to-splunk](stacks/03-to-splunk/README.md) | The routes to Splunk, the steps for the Splunk team, and the Splunk app that holds each incident's state |
| [04-to-sentinel](stacks/04-to-sentinel/README.md) | The routes to Microsoft Sentinel, the steps for the Splunk team, and two-way synchronisation |
| [05-observability](stacks/05-observability/README.md) | The alerts on each route, and what each one detects |
| [02-splunk](stacks/02-splunk/README.md) and [06-splunk-addons](stacks/06-splunk-addons/README.md) | The optional test server, and how its add-ons are configured without a manual step |
| [07-aws-to-sentinel](stacks/07-aws-to-sentinel/README.md) | AWS as a source: the pull route and the push route, what each needs in AWS, and how to prove them |
| [policies](policies/README.md) | The Terraform policies that define the boundaries between Microsoft's cloud and Splunk |

## Deployment modes

Splunk's routes run in two directions, and either can be deployed without the other. The `direction`
setting selects the routes an estate deploys, from Splunk's point of view, and `./ldo-siem stacks` lists
the stacks it excludes.

| `direction` | What it carries | Stacks |
| --- | --- | --- |
| `push` | Splunk's alerts and events, into Microsoft Sentinel | 01, 04, 05, and 02 for a test server |
| `pull` | Microsoft's incidents and events, to Splunk | 01, 03, 05, and 02 and 06 for a test server |
| `both`, the default | Both. Each platform sees what the other detected, and neither changes what the other holds unless `sync_back` is enabled | All of them |

```sh
./ldo-siem set direction push   # Splunk into Sentinel only
./ldo-siem set direction pull   # Microsoft to Splunk only
./ldo-siem unset direction      # both
```

Set the direction before the first apply. A later change of direction removes nothing: destroy the
stack you no longer need by name, as in `./ldo-siem destroy to-sentinel`.

## Incident synchronisation

Microsoft Sentinel is the leader and Splunk is the follower. A Splunk app, `siembiosis_incidents`, holds
the status, classification, severity and owner of every Sentinel incident in a lookup of the same name,
so an incident that is closed or reassigned in Sentinel shows the same state in Splunk a few minutes
later. Comments are not synchronised.

Two-way synchronisation is optional and off by default. With `./ldo-siem set sync_back true`, a change
that an analyst requests in Splunk is applied in Microsoft Sentinel by a second Logic App. If the
incident has changed in Sentinel since Splunk last received its state, the request is cancelled and
Sentinel's change stands. Splunk's own credentials stay read-only: the Logic App authenticates with its
managed identity, which holds a custom role limited to reading and writing incidents in the one
workspace.

![Incident synchronisation in seven steps. Microsoft Sentinel writes a row to the SecurityIncident table on every change to an incident. The data export rule sends the row to an Event Hub, and the Splunk Add-on for Microsoft Cloud Services reads it. A scheduled search in Splunk keeps each incident's latest state in a lookup. With sync_back, which is optional and off by default, an analyst requests a change in Splunk, a scheduled search posts each change that is due to a second Logic App, and the Logic App applies it only while Sentinel still holds the state Splunk saw. A failed run raises an incident in Sentinel.](docs/diagrams/export/siembiosis-Sync.svg)

[Incident synchronisation](docs/design.md#incident-synchronisation) in the design describes both
directions, how conflicts are resolved, and what is out of scope.

## Network boundary

Every connection between Microsoft's cloud and Splunk is outbound from Splunk's network, over TLS.
Splunk pushes the first two routes and pulls the last three, and nothing in Microsoft's cloud connects
to Splunk, so Splunk's network needs outbound access only.

![Five connections, each opened from Splunk's network. Splunk's webhook pushes alerts to a Logic App, and the agent on its server pushes events to a data collection endpoint. Splunk's add-ons pull Sentinel tables from Event Hubs, raw Defender events from an Event Hub and incidents from Microsoft Graph. Inside Microsoft's cloud, the Logic App and the endpoint write to Sentinel's tables, and the data export rule and Defender write to the hubs. There is no inbound connection to Splunk's network.](docs/diagrams/export/siembiosis-Connections.svg)

- Splunk's add-ons authenticate as one app registration, with a certificate. The app registration holds
  `SecurityIncident.Read.All` and `Azure Event Hubs Data Receiver`, and cannot change an incident.
- The Event Hubs accept Microsoft Entra ID authentication only: shared access keys are disabled by
  default. A private endpoint for Splunk is optional.
- Each Logic App's address is signed, and its callers are restricted to the addresses you list. It
  writes to Microsoft Sentinel with its own managed identity.
- [Terraform policies](policies/README.md) state each boundary as a rule: nothing connects to Splunk's
  network, Splunk can only read what it pulls, and what it pushes to accepts calls from Splunk alone.
  HCP Terraform or Terraform Enterprise evaluates them against a plan, and each stack's variable
  validation and tests hold the same boundaries without it.

[Connection model](docs/design.md#connection-model) lists each connection with its port and its
authentication, and [Private networking](docs/design.md#private-networking) describes the changes for a
network with no public endpoints.

## Stacks

| Stack | What it deploys |
| --- | --- |
| [01-platform](stacks/01-platform/README.md) | The Microsoft Sentinel workspace, the custom tables that Splunk's alerts and events are stored in, and the data collection endpoint they are sent through |
| [02-splunk](stacks/02-splunk/README.md) | A Splunk server to test against. Omit it when you have your own Splunk |
| [03-to-splunk](stacks/03-to-splunk/README.md) | The app registration Splunk authenticates as, the Event Hubs, and the data export rule: incidents, Defender events and Sentinel tables, to Splunk |
| [04-to-sentinel](stacks/04-to-sentinel/README.md) | The Logic Apps, the analytics rules and the data collection rule: Splunk's alerts and events, to Microsoft Sentinel |
| [05-observability](stacks/05-observability/README.md) | Azure Monitor alerts that email you when a route stops carrying data, or Splunk's certificate is about to expire |
| [06-splunk-addons](stacks/06-splunk-addons/README.md) | The add-ons on the test server, configured through a Bastion that exists only while the apply runs. Omit it when you have your own Splunk |
| [07-aws-to-sentinel](stacks/07-aws-to-sentinel/README.md) | AWS as a source, in AWS and in Azure: a trail, a bucket and a queue that Microsoft Sentinel's connector reads, and a rule and a function that send GuardDuty's findings. Excluded until `aws_method` is set |

Each stack is a Terraform root configuration with its own state. The stacks are applied in numerical
order, and the environment is the Terraform workspace. A stack looks up another stack's resources by
name, so no id or address is copied from one to the next: keep `short`, `loc` and the workspace the same
in each. Every resource name follows the
[Libre DevOps naming convention](https://libredevops.org/docs/documents/azure-naming-convention/).

![Seven stacks in deployment order: 01-platform, 02-splunk, 03-to-splunk, 04-to-sentinel, 05-observability, 06-splunk-addons and 07-aws-to-sentinel. The direction setting selects among Splunk's: pull excludes 04-to-sentinel, push excludes 03-to-splunk and 06-splunk-addons, and both deploys every stack. 07-aws-to-sentinel is excluded until aws_method is set. Incident synchronisation runs from Sentinel to Splunk, and from Splunk to Sentinel as an option.](docs/diagrams/export/siembiosis-Stacks.svg)

## The ldo-siem command

`ldo-siem`, at the top of the repository, deploys and operates an estate. It needs Python 3 and the
Azure CLI, and the AWS CLI where AWS is a source, and installs nothing. It locates each resource by name, as the stacks do, so it never reads
Terraform's state. Each stack's README describes when a command is needed, and
`./ldo-siem <command> --help` lists its options.

| Command | What it does |
| --- | --- |
| `./ldo-siem set`, `unset`, `settings` | Stores a setting for the environment, removes one, or lists them |
| `./ldo-siem stacks` | Lists the stacks in deployment order, and the ones the settings exclude |
| `./ldo-siem plan`, `apply`, `destroy` | Runs Terraform over one stack, or over every stack the `direction` includes in order, with the stored settings. With the test server, `apply all` also uploads Splunk's files, registers the server's certificate, and finishes by configuring Splunk's add-ons |
| `./ldo-siem status` | Reports whether each route is still carrying data, with the evidence. It exits with 1 when a route needs attention, so it can run on a schedule |
| `./ldo-siem prove alerts`, `prove events` | Sends a marked alert or event from Splunk through its route, and waits for it in Microsoft Sentinel |
| `./ldo-siem prove all` | With the test server: sends an event and an alert, waits for the incident, and finds the incident in Splunk, delivered by both add-ons. It exits with 1 unless every route carried the mark |
| `./ldo-siem prove sync` | With the test server: raises an incident in Sentinel, closes it there, and finds each state in Splunk's lookup. With `sync_back`, it then requests a change in Splunk and finds it in Sentinel, and confirms that Sentinel's change stands when the two conflict |
| `./ldo-siem prove aws` | With `aws_method` set and the AWS CLI signed in: makes a marked call that CloudTrail records and finds it in `AWSCloudTrail`, and invokes the function with a marked finding and finds it in `AWSGuardDuty` |
| `./ldo-siem certificate rotate`, `retire`, `list` | Replaces the certificate Splunk authenticates with, without an interruption |
| `./ldo-siem webhook show`, `rotate` | Prints the address Splunk posts its alerts to, or issues a new one and invalidates the old one. `--for incidents` selects the address that `sync_back` deploys |
| `./ldo-siem stream show`, `set`, `remove` | Enables or disables Defender's stream of raw events |
| `./ldo-siem hub read` | Reads an Event Hub as Splunk would, and reports what it holds |
| `./ldo-siem server upload` | Uploads Splunk's add-ons and licence to the test server, and restarts Splunk when one has changed |
| `./ldo-siem server stop`, `start` | Stops the test server between tests, so that Azure charges for its disk only, or starts it again. An apply or a destroy that changes a stopped server starts it first |
| `./ldo-siem pipeline` | Prints the settings and the stacks for a run in GitHub Actions, as the Deploy workflow reads them |

[05-observability](stacks/05-observability/README.md) monitors the same signals continuously and emails
you. `status` checks them on demand and needs no stack of its own.

## Deploying locally

`./ldo-siem set` stores a setting in `<workspace>.tfvars.json`, which git ignores, and every later plan
and apply uses what is stored there. Store every setting this way. Terraform removes whatever an apply
does not supply, so a setting that existed only in one shell is reverted by the next apply from
another: the tables stop being exported, or Splunk loses its certificate. A pipeline can supply
`TF_VAR_<name>` in its environment instead, which takes precedence.

Run one plan, apply or destroy at a time on a machine, including `certificate rotate` and `retire`,
which both apply. Each run opens the state account's firewall to the machine's address and closes it
when the run ends, so the first of two concurrent runs to finish would lock the second out.

`./ldo-siem apply all` deploys every stack in order. It excludes the test server unless
`test_server_enabled` is set, and AWS's stack unless `aws_method` is set. That stack builds in AWS as
well, so a run that includes it needs a sign-in to AWS (`aws login`, or `AWS_PROFILE`) and stops before
it plans anything without one. A single stack is applied by name, as in `./ldo-siem apply platform`, and
`./ldo-siem plan` shows the changes first.

## Deploying from GitHub

The [Deploy](.github/workflows/deploy.yml) workflow runs the same apply from GitHub: Actions, Deploy,
Run workflow. It plans the stacks the `direction` includes, runs the same checks as a workstation, and
applies when you tick the box. It runs only when someone starts it.

- It signs in to Azure with OpenID Connect, as the pipeline's identity, and stores no secret. It needs
  the variables `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and `AZURE_SUBSCRIPTION_ID` for that identity, and
  the secrets `TFSTATE_RESOURCE_GROUP`, `TFSTATE_STORAGE_ACCOUNT` and `TFSTATE_BLOB_CONTAINER` for the
  state.
- The environment's settings are a repository variable, `SIEMBIOSIS_SETTINGS_DEV` for `dev`, holding
  what `dev.tfvars.json` holds. Store no secret in it, because a variable is not hidden.
- It shares Terraform's state with a workstation. Each stack carries two tags that record where it was
  deployed from, so an apply from the other place changes those tags and nothing else.
- It never deploys the test server. Splunk's files are in no repository, so the test server is built
  from a workstation.
- With `aws_method` in the settings it deploys [07-aws-to-sentinel](stacks/07-aws-to-sentinel/README.md)
  too, and signs in to AWS as a role, with OpenID Connect and no key. That needs the secret
  `AWS_ROLE_ARN`, for a role whose trust admits this repository, and the variable `AWS_REGION`. The
  account's id is hidden in the log.

The [Prove AWS](.github/workflows/prove-aws.yml) workflow tests AWS as a source from end to end in an
environment of its own. One run applies the platform and AWS's stack, runs `./ldo-siem prove aws`,
destroys both whatever happened, and fails if anything it built is still there.

## Checks

`just ci` runs everything CI checks. It signs in to nothing and creates nothing, and `just` on its own
lists the recipes.

| Check | What it catches | Run it with |
| --- | --- | --- |
| Format and validate | A Terraform file that is not in canonical format, or a stack that does not initialise without its backend or is not valid | `just check` |
| tflint | Terraform's recommended rules and the azurerm ruleset, over each stack | `just lint` |
| trivy | A HIGH or CRITICAL misconfiguration | `just scan` |
| Tests | A stack that no longer plans the right resources, or accepts a setting it should reject, with every provider mocked | `just test` |
| Terraform policies | A fault in the policies that define the boundaries between Microsoft's cloud and Splunk: their format, the attributes they read, and their tests. The check also confirms that a test fails when any one condition is removed | `just policy` |
| Command tests | A fault in `ldo-siem`, with Azure mocked | `just test-cli` |
| Script tests | A fault in the scripts, or in the configuration of the Splunk apps | `just test-scripts` |
| Vector | A fault in the Vector configuration that a Splunk server without Azure Arc runs | `just vector` |
| Shell and PowerShell | A shellcheck finding, or a PSScriptAnalyzer error or warning | `just shell`, `just pwsh-analyze` |
| Links | A relative Markdown link to a file or a heading that does not exist | `just links` |
| House style | An en dash or an em dash in any file | `just dashes` |
| Secrets | A key, token or password in the working tree, or in any commit | `just secrets` |
| CodeQL, dependency review and OpenSSF Scorecard | Security findings in the workflows and scripts, a pull request that adds a dependency with a known advisory, and repository hygiene | GitHub |

## Diagrams

The diagrams are draw.io pages in [docs/diagrams/siembiosis.drawio](docs/diagrams/siembiosis.drawio).
Edit the file in draw.io, then run `just diagrams` to export each page to `docs/diagrams/export` as an
SVG with the diagram embedded. GitHub renders the SVG, and draw.io can still open it.

| Page | What it shows |
| --- | --- |
| [Routes](docs/diagrams/export/siembiosis-Routes.svg) | The five routes, and the resources each one passes through |
| [Connections](docs/diagrams/export/siembiosis-Connections.svg) | Which side opens each connection, on which port, and that none is inbound to Splunk's network |
| [Sync](docs/diagrams/export/siembiosis-Sync.svg) | Incident synchronisation from Sentinel to Splunk, and the optional return path |
| [AWS](docs/diagrams/export/siembiosis-AWS.svg) | The two routes from AWS, and how each signs in to the other cloud without a secret |
| [Stacks](docs/diagrams/export/siembiosis-Stacks.svg) | The stacks in deployment order, and the stacks each `direction` deploys |
| [Test server](docs/diagrams/export/siembiosis-Test-server.svg) | How one apply builds the test server and configures its add-ons |

## Repository layout

```text
stacks/01-platform/        the Sentinel workspace, the custom tables and the data collection endpoint
stacks/02-splunk/          an optional Splunk server to test against
stacks/03-to-splunk/       the app registration, the Event Hubs and the data export rule, and the Splunk apps
stacks/04-to-sentinel/     the Logic Apps, the analytics rules and the data collection rule for events
stacks/05-observability/   the Azure Monitor alerts on each route
stacks/06-splunk-addons/   Splunk's add-ons on the test server, configured through a temporary Bastion
stacks/07-aws-to-sentinel/ AWS as a source: CloudTrail by pull and GuardDuty by push, in AWS and in Azure
cli/ldo_siem/              the ldo-siem command
policies/                  the Terraform policies that define the boundaries between Microsoft's cloud and Splunk
docs/                      the design, and the diagrams
scripts/                   the deploy script, the link check, the Vector check and the check after an AWS proof
tests/                     tests for the command, the scripts, the policies and the Vector configuration
.github/workflows/         CI, CodeQL, dependency review, Scorecard, the manual deploy and the AWS proof
justfile                   the checks and the deploy, as just recipes
ldo-siem                   the entry point of the command
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see [SECURITY.md](SECURITY.md). The
checks and the layout of the stacks follow the
[Azure SOC Accelerator](https://github.com/libre-devops/azure-soc-accelerator), which turns Microsoft
Sentinel incidents into tickets.

## Licence

[MIT](LICENSE).

Splunk, Microsoft Sentinel and Microsoft Defender are trademarks of their owners. SIEMbiosis is
affiliated with neither company and contains no Splunk software: download the add-ons from Splunkbase
and bring your own licence.
