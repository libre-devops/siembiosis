# Design

SIEMbiosis has five routes in two directions. Three rules decided how each one works:

- **Ask little of the Splunk team.** They install two of Splunk's own add-ons and one small app, put a
  webhook on the alerts they choose, and list the sourcetypes to send. They reshape nothing.
- **Shape data in one place.** That is the data collection rule's
  [KQL](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-transformations),
  in Terraform. Whatever carries the data only carries it.
- **A managed identity where the products allow one**, then a certificate, then a client secret.

Most of this has run: see [Proven so far](#proven-so-far) and [Still to prove](#still-to-prove).

![The five routes, and what carries each one](diagrams/export/siembiosis-Routes.svg)

The drawings are the pages of [docs/diagrams/siembiosis.drawio](diagrams/siembiosis.drawio): the routes
here, the connections under [Push, pull and sync](#push-pull-and-sync), the stacks in the
[README](../README.md#stacks), and the test server in
[06-splunk-addons](../stacks/06-splunk-addons/README.md). Edit them in draw.io, then run `just diagrams`.

## Microsoft to Splunk

**Incidents.** The [Splunk Add-on for Microsoft Security](https://splunkbase.splunk.com/app/6207)
polls Microsoft Graph for Defender XDR incidents. Sentinel's incidents arrive the same way once the
workspace is
[connected to the Defender portal](https://learn.microsoft.com/en-us/graph/alertsv1-alertsv2-migration).
The add-on signs in as an app registration with `SecurityIncident.Read.All`.

**Raw Defender events.** Defender XDR's
[streaming API](https://learn.microsoft.com/en-us/defender-xdr/streaming-api-event-hub) sends its
hunting tables to an Event Hub, and the same add-on reads it. The app registration needs
`Azure Event Hubs Data Receiver`.

**Sentinel tables.** A Log Analytics
[data export rule](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-data-export) sends
the tables you list to an Event Hub in the workspace's region, from the moment it starts and nothing
older. The
[Splunk Add-on for Microsoft Cloud Services](https://splunkbase.splunk.com/app/3110) reads it, as the
same app registration.

If the Splunk team cannot install an add-on, a Sentinel playbook can post incidents to Splunk's HTTP
Event Collector instead. The collector's token is then a secret, kept in Key Vault.

## Splunk to Sentinel

**Alerts.** Each alert the Splunk team picks gets a webhook to a Logic App. The Logic App adds the
time and its run id, and posts the alert to the
[Logs Ingestion API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview)
with its managed identity. An analytics rule on `SplunkAlerts_CL` raises the incident, with the severity
and the user, host and address the Splunk search returned. A second rule raises one when an alert could
not be written.
[Splunk's webhook](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.6/configure-alert-actions/use-a-webhook-alert-action)
has limits:

- It sends the first result only, so set the alert to trigger once for each result.
- It has a URL and no sign-in. The Logic App's URL is signed, and its callers are limited by address.
- Splunk Enterprise lets it call any address at all until you
  [turn on its allow list](../stacks/04-to-sentinel/README.md#alerts). Splunk Cloud Platform has the list on.

**Events.** Splunk Enterprise's
[Ingest Actions](https://help.splunk.com/en/data-management/onboard-data-to-splunk-enterprise/get-data-in/10.6/improve-the-data-input-process/use-ingest-actions-to-improve-the-data-input-process)
can write a copy of chosen events to a folder on the server that parses them, which Splunk Enterprise has
[done since 9.3](https://lantern.splunk.com/Platform_Data_Management/Optimize_Data/Using_file_system_destinations_with_file_system_as_a_buffer).
The Splunk team installs a small app that names the folder and lists the sourcetypes. Each line in it is
one event as JSON, whole, with its time, host, source and sourcetype. A sender on the same server reads
the folder and posts the lines to Azure over HTTPS. The files are the buffer: while Azure is out of
reach, they wait on disk.

The sender belongs where Splunk is, so on-premises when Splunk is. Splunk Cloud Platform cannot write
files, so there the events have to pass through a heavy forwarder of your own.

The first design used syslog. It needed a second server to receive it, it does not carry the index,
source or sourcetype, and by default Splunk cuts each event at 1,024 bytes.

Microsoft's own [Sentinel add-on for Splunk](https://splunkbase.splunk.com/app/5312) is not used. It
is archived, and
[the API it calls](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-collector-api) has
been out of support since 14 September 2026.

## Push, pull and sync

Every route is a pull or a push, and none is both. The words mean one thing throughout:

- **Pull.** The side that wants the data opens the connection and asks for it.
- **Push.** The side that has the data opens the connection and sends it.
- **Sync.** One thing kept the same on both sides. That takes a pull and a push about the same thing,
  and a rule for which side wins.

**Splunk's side opens every connection between the two.** It pulls from Microsoft and it pushes to
Microsoft. Nothing at Microsoft calls into Splunk, so Splunk's network needs a way out over TLS and no
way in.

![Five connections, each opened from Splunk's network. Splunk's add-ons pull incidents from Microsoft Graph, raw Defender events from an Event Hub and Sentinel tables from Event Hubs. Splunk's webhook pushes alerts to a Logic App, and the sender on its server pushes events to a data collection endpoint. Inside Microsoft's cloud, Defender and the data export rule write to the hubs, and the Logic App and the endpoint write to Sentinel's tables. Nothing calls into Splunk's network.](diagrams/export/siembiosis-Connections.svg)

| Route | Model | Who opens the connection | To what | Port | It signs in with |
| --- | --- | --- | --- | --- | --- |
| Incidents to Splunk | Pull | Splunk's add-on, on a timer | Microsoft Graph | 443 | The app registration's certificate |
| Raw Defender events to Splunk | Pull | Splunk's add-on, and holds it open | The Event Hub Defender writes to | 5671, or 443 through a proxy | The same certificate, as `Azure Event Hubs Data Receiver` |
| Sentinel tables to Splunk | Pull | Splunk's add-on, and holds it open | The Event Hub the export rule writes to | 443 or 5671, by the input's Transport Type | The same certificate and role |
| Splunk alerts to Sentinel | Push | Splunk, as each alert fires | The Logic App's signed address | 443 | The signature in the address, from the addresses you list |
| Splunk events to Sentinel | Push | The sender on Splunk's server | The data collection endpoint | 443 | The server's own identity, or with Vector the app registration's certificate |
| Changes to incidents, to Sentinel, with `sync_back` | Push | Splunk, every five minutes while a change is due | A second Logic App's signed address | 443 | The signature in the address, from the addresses you list |

Each boundary is also a [Terraform policy](../policies/README.md), so a plan that opens a way into
Splunk's network, lets Splunk write where it only reads, or opens the Logic App to anybody is reported.

Three more pushes never leave Microsoft's cloud: Defender to its Event Hub, the data export rule to its
Event Hub, and the Logic App to the Logs Ingestion API. An Event Hub is what turns Microsoft's push into
Splunk's pull. Microsoft writes when it has something, Splunk reads when it can, and the hub keeps what is
in between for `event_hub_retention_days`.

### What you can take

The two directions share [01-platform](../stacks/01-platform/README.md) and nothing else, so either can
be taken without the other. The `direction` setting says which, and
[`ldo-siem apply`](../README.md#deploy-it) builds only what it needs.

| `direction` | What moves | Stacks |
| --- | --- | --- |
| `pull` | Microsoft's incidents and events, into Splunk. Nothing is written to Sentinel | 01, 03, 05, and 06 with the test server |
| `push` | Splunk's alerts and events, into Sentinel. Nothing is read from Microsoft | 01, 04, 05 |
| `both`, the default | Both of those. Each SIEM sees what the other found, and neither changes what the other holds unless [`sync_back`](#sync) says so | All of them |

Below the direction, each route has a switch of its own: `sentinel_tables` for the tables,
`azure_monitor_agent_enabled` and `vector_identity` for the events, and the webhook for the alerts, which
is on only the alerts the Splunk team puts it on.

### What is not built

Each direction could have gone the other way round. Neither does, because both need a way into Splunk.

| | Pull | Push |
| --- | --- | --- |
| Microsoft to Splunk | Built | Not built. A Sentinel playbook would post to Splunk's HTTP Event Collector, for a Splunk team that cannot install an add-on. It needs a way into Splunk, and a token kept in Key Vault |
| Splunk to Sentinel | Not built. Sentinel would have to call Splunk's search API, which needs a way into Splunk and an account there | Built |

### Sync

One SIEM leads and the other follows. The leader's state of an incident is copied to the follower.
Microsoft Sentinel leads and Splunk follows. Both ways is an option, `sync_back`, and never the default:
with it, a change somebody makes in Splunk is made in Sentinel too.

What is kept in step is an incident's status, the reason it was closed with, its severity and its owner.
Comments are not.

**Sentinel to Splunk.** Most of it was there: Sentinel writes a row to `SecurityIncident` each time an
incident changes, the data export rule sends the row to the hub, and Splunk's add-on indexes it. The app
[siembiosis_incidents](../stacks/03-to-splunk/README.md#incidents-kept-in-step) adds the rest. Every five
minutes a search reads the rows Splunk indexed in the last day, and writes each incident's newest state
to a lookup of the same name, which any search or dashboard reads. It opens no connection: nothing more
is asked of Microsoft, and nothing is sent to it.

- **The lookup is Splunk's incident.** Splunk has none of its own without Splunk Enterprise Security.
  Enterprise Security's own findings are not written yet.
- **An older row never undoes a newer state.** A row is left out when the lookup holds a later change,
  so rows may arrive late, twice or out of order.
- **A stopped Splunk catches up by itself.** A day of rows is read each time, and the hub keeps what
  Splunk has not read for `event_hub_retention_days`.
- **The key is the SIEM, the workspace and the incident's id there,** so two workspaces never meet in
  the lookup, and neither would a third SIEM.
- **It needs `SecurityIncident` among `sentinel_tables`.** Microsoft Graph is not read for this: it
  holds a workspace's incidents only where the workspace is connected to the Defender portal, and the
  table has them either way.

**Splunk to Sentinel, with `sync_back`.** It is a push, so Splunk's side still opens the connection, and
it takes both directions: the change goes out through
[04-to-sentinel](../stacks/04-to-sentinel/README.md#changes-to-incidents), about an incident Splunk
learnt of through 03-to-splunk.

1. **In Splunk a change is asked for.** Somebody runs the macro `siembiosis_incidents_change` over the
   incident's row of the lookup. The lookup itself is not changed: it goes on saying what Sentinel
   says. The change is kept in a second lookup, `siembiosis_incident_changes`, with what the first one
   said of the incident at the time.
2. **A search sends it.** Every five minutes each change that is due goes to a second Logic App through
   Splunk's webhook, one change to a call.
3. **The Logic App makes it, while Sentinel still says what Splunk saw.** It reads the incident and
   holds its status, closing reason, severity and owner against what Splunk saw. Where they are the
   same it writes the change. Where they differ, somebody changed the incident in Sentinel after Splunk
   last heard, and the run ends as cancelled. That is the rule for two changes at once: Sentinel leads,
   so its own change stands.
4. **Splunk learns how it ended from what Sentinel sends back.** The change Sentinel made is a new row
   of `SecurityIncident` like any other, and reaches the lookup the way every row does. A change is
   `done` when the lookup says what was asked for, `overtaken` when it says something other than what
   it said at the time, and `replaced` when a later change was asked of the same incident first.
   Nothing at Microsoft calls Splunk to say so.

- **A change is sent until it shows.** Splunk's webhook does not wait for an answer, so a change that
  has not shown is sent again twenty minutes later, three times in all, and then ends as `gave up`.
  The same change twice does no harm: the second time Sentinel says it already.
- **A change made in between is not written over.** The Logic App writes with the etag it read, so
  where Sentinel changed the incident between the two, Sentinel refuses the write. The run fails, and
  the change is held against Sentinel's new state the next time it is sent.
- **Splunk itself can still change nothing at Microsoft.** Its certificate reads, as before. What
  changes an incident is the Logic App, as its own identity, with a role made for it that reads and
  writes incidents and nothing else, given at the one workspace. Microsoft's own role for the work,
  Microsoft Sentinel Responder, also reads every table and runs playbooks.
- **A run that fails raises an incident.** The rule `Splunk incident change not made` watches the
  Logic App. A cancelled run is not a failure, and raises nothing.
- **Who may ask is who may write the lookup of changes,** which is an admin in Splunk until the Splunk
  team gives a role of analysts write on it.

**Not built.** Splunk leading, with Sentinel as the follower. Comments. Splunk Enterprise Security's own
findings in place of the lookup. One Splunk sending changes to more than one workspace: its search has
one address.

## Signing in

| Route | With Azure Arc | Without it |
| --- | --- | --- |
| Splunk events to Sentinel | [Azure Monitor Agent](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-log-json), as the server's own identity | [Vector](https://vector.dev/docs/reference/configuration/sinks/azure_logs_ingestion/), with a certificate or a client secret |
| Splunk alerts to Sentinel | The Logic App's managed identity | The same |
| Microsoft to Splunk | A certificate the server makes for itself. Only its public half leaves | The same, or a client secret |

The app registration holds up to two certificates, so Splunk changes from an old one to a new one
[with no gap](../stacks/03-to-splunk/README.md#a-new-certificate).

Azure Monitor Agent signs in only as the machine's
[own identity](https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-requirements),
which is why the second path has a different sender. Splunk's add-ons take a certificate or a client
secret, and no managed identity.

## In a private network

There are two tiers, as in the
[Azure SOC Accelerator](https://github.com/libre-devops/azure-soc-accelerator/blob/main/docs/enterprise-tier.md).
The first uses Consumption Logic Apps on public addresses. The second runs them as Logic App Standard
inside your own network. The private side calls out, and nothing calls in unless a Microsoft service
has to.

| Route | What gets in the way | What to do |
| --- | --- | --- |
| Incidents to Splunk | Microsoft Graph and Entra ID are public addresses | Send Splunk's HTTPS out through your proxy, which the add-on supports |
| Raw Defender events to Splunk | A closed hub lets in only [trusted services](https://learn.microsoft.com/en-us/azure/event-hubs/event-hubs-ip-filtering#trusted-microsoft-services), and Microsoft's list of them leaves Defender out | Close it with the trusted services exception on: Defender's events got in all the same. Watch that they keep coming, and if they stop, stream to a [storage account](https://learn.microsoft.com/en-us/defender-xdr/streaming-api-storage) instead |
| Sentinel tables to Splunk | Data export cannot reach a closed hub | The same exception covers Azure Monitor. Splunk reads both hubs through a private endpoint |
| Splunk alerts to Sentinel | Splunk has to find and reach the Logic App's private address | A private endpoint over VPN or ExpressRoute, with its DNS zone forwarded from on-premises |
| Splunk events to Sentinel | The sender needs a way out to Azure | HTTPS through your proxy. [Azure Arc gateway](https://learn.microsoft.com/en-us/azure/azure-arc/servers/arc-gateway) cuts Arc's list to seven addresses, and Azure Monitor Agent adds the workspace's own |

The workspace and the data collection endpoint stay on public addresses with Entra ID sign-in. An
Azure Monitor private link scope would close them, but its DNS zones then answer for every Azure
Monitor resource on that DNS, so it is an option and not the default.

## No loops

A table that Splunk writes to is never exported, and a sourcetype that came from Microsoft is never
forwarded. Without both, one event goes round for ever, and each side charges for it.

Incidents need a third rule, because Splunk reads every incident, those its own alerts raised included.
A Splunk alert about an incident Defender already has is kept in the table and raises nothing.

With `sync_back` a change goes round once and stops. What Sentinel says of an incident is written to
the lookup of incidents and to nothing else. Only a change somebody asked for in Splunk is kept in the
lookup of changes, and only that lookup is sent. The change the Logic App makes comes back as a row like
any other, is written to the lookup of incidents, and ends there.

## Watching the routes

A route that stops says nothing. Splunk's certificate expires, and the one the test server makes lasts
180 days. A hub keeps what Splunk has not read for 7 days and then drops it. Defender's stream is a setting somebody can
remove. So [05-observability](../stacks/05-observability/README.md) asks the workspace on a timer, and
emails when the answer is wrong.

| What is watched | What the alert reads | Why that |
| --- | --- | --- |
| Splunk reading the hubs, and events reaching them | The namespace's count of messages in and out, sent to the workspace | A metric alert may not fire when a metric reports nothing at all, and nothing at all is the fault here. A query that adds up the rows it finds has an answer either way |
| A Splunk server sending events | When each server's last row arrived in `SplunkEvents_CL` | The event's own time can be old. The time it arrived cannot |
| Splunk signing in | Microsoft Entra ID's sign-in logs for the app registration | It is the only trace Splunk leaves when it reads incidents from Microsoft Graph |
| Rows Azure refused | The errors each data collection rule logs | A row that does not fit is dropped, and the log is the only record |
| Splunk's certificates | The day each expires, read from the certificate when the stack is applied | Nothing has to be looked up, and nobody types a date |
| The workspace | Azure Resource Health | Every other alert reads the workspace, so none of them can say it is down |

An alert about something that stopped has to tell a stop from a route nobody uses. Each one looks back
two days for the last sign of life, and fires only where there was one. Two days is as far as Azure lets
a rule read, so a route that has been silent for longer raises nothing more.

Azure sends a namespace's metrics to a workspace as one figure for all its hubs, so the two hubs are
watched as one. A Splunk that cannot reach the Logic App is not watched at all: nothing in Azure knows
there was an alert.

Each Logic App's failed runs are watched from [04-to-sentinel](../stacks/04-to-sentinel/README.md), by a
rule that raises an incident: `Splunk alert not written`, and with `sync_back`
`Splunk incident change not made`. `ldo-siem status` counts the same runs, and says of the second
Logic App how often Sentinel's own change stood.

## Looking after it

The stacks are applied once, and what follows is small and has to be easy: a certificate that expires, a
setting that changes, an address that leaked, a route somebody doubts. One command, `ldo-siem`, does
each of them. It sits in this repository because it works by the stacks' own names and variables, and
needs only Python and the Azure CLI.

| It does | Why it is a command, and not a line in a README |
| --- | --- |
| Keeps each environment's settings in a file git ignores, and runs every plan and apply with them | Terraform takes away whatever an apply does not give it. A setting that lived in one shell is undone by the next apply from another |
| Changes Splunk's certificate in two steps, a new one beside the old and then the old one gone | The app registration holds two, so there is no moment when Splunk cannot sign in. Doing it by hand means two stacks and the right order |
| Says whether each route still carries data | It asks what [05-observability](../stacks/05-observability/README.md)'s alerts ask, on demand, with the same limits, and can tell the two hubs apart |
| Sends a marked alert or event through, and waits for it | It is the only way to know a route works before Splunk has something real to send |
| Makes a new address for the webhook | The address is the secret. Terraform does not hold it, so no apply can change it |

It finds what a stack built by name, as the stacks find each other, so it never reads Terraform's state
and needs no stack's outputs.

## Proven so far

On 25 December 2026, in Azure and a Microsoft 365 E5 tenant, with Splunk 10.4.6 on a server in a private
network. Splunk's add-ons were not there, so on the three routes into Splunk a script used Splunk's
certificate in their place.

**Incidents to Splunk.** The certificate read incidents from Microsoft Graph, Sentinel's own included.
Graph refused it users and sign-in logs.

**Raw Defender events to Splunk.** For one stretch of 49 minutes, Defender's tables held 2,764 events from
the server. The hub had every one of them, once each. An event took one to two and a half minutes.

**Sentinel tables to Splunk.** Three tables reached their hub, starting three minutes after the rule was
made.

**Splunk alerts to Sentinel.**

- A scheduled search with three results became three alerts in one High incident, each with its user, host
  and address. It took five and a half minutes.
- A caller from another address was refused. So was the old address, once a new one was made.
- An alert that quoted the incident raised nothing.
- When the Logic App had lost its role, the alert it could not write raised an incident 17 minutes later.
  With the role back, resubmitting the run delivered the alert.

**Splunk events to Sentinel.**

- The server lost its way out to Azure for ten minutes. Azure Monitor Agent and Vector each delivered all
  40 events written around that time, once each.
- Lines of 10,000 characters, accents, Japanese and JSON arrived whole.
- Vector signed in with a certificate, and with a client secret.

The hubs had their shared keys off all along, and for the last part public access off too.

On 30 December 2026 the five stacks were applied again from nothing, with `ldo-siem`, in the same
tenant. Its Microsoft 365 E5 licence had lapsed by then, so Microsoft Sentinel stood alone, with no
Defender product, and nothing was streamed. Splunk ran on a Developer licence.

- **Sentinel alone carries four of the routes.** With no Defender licence, Microsoft Graph still gave
  Splunk's certificate the incident Sentinel raised, the workspace being connected to the Defender
  portal, and still refused it the list of users. Raw Defender events are the one route that needs a
  Defender product.
- **One mark went all the way round.** An alert posted from the Splunk server was in `SplunkAlerts_CL`
  four minutes later and an incident after eight. The incident then came back two ways, each read on the
  Splunk server with Splunk's certificate: from Microsoft Graph, and from the hub over the private
  endpoint, as one row of `SecurityIncident` and one of `SecurityAlert`.
- **A scheduled search in Splunk with two results** fired Splunk's own webhook action twice. Both rows
  were in `SplunkAlerts_CL` five seconds later, and one Low incident held them three minutes after that.
- **An event indexed in Splunk** was in the folder within the minute, and in `SplunkEvents_CL` four
  minutes later, through Azure Monitor Agent.
- **`ldo-siem` ran against the estate:** `plan` and `apply`, `set`, `status`, `prove alerts`,
  `prove events`, `certificate rotate` and `list`, `webhook show` and `rotate`, and `hub read` on the
  Splunk server. Once `webhook rotate` had made a new address, the old one got a 401.
- **Azure took every rule in 05-observability,** the certificate's included, whose query reads no table.
- **Splunk's add-ons signed in with the certificate.** The Splunk Add-on for Microsoft Security 5.1.0 and
  the Splunk Add-on for Microsoft Cloud Services 6.3.5 each took the certificate and its key as one PEM
  file, and their accounts and inputs were made through the add-ons' own REST handlers, with no visit to
  Splunk Web. Both incidents were then in Splunk's index twice over: from Microsoft Graph as
  `ms365:defender:incident`, with their alerts as `ms365:defender:incident:alerts`, and from the hub as
  `mscs:azure:eventhub`, two rows of `SecurityIncident` and three of `SecurityAlert`. The input for
  Defender's hub connected and found it empty.
- **The rule against loops held, with an incident as the add-on hands it to Splunk.** A scheduled search
  in Splunk found the first incident among what the add-on had brought in, and Splunk's webhook action
  sent it back as an alert. The row was in `SplunkAlerts_CL` with the incident's name and its address in
  Defender, and twelve minutes later Sentinel had raised nothing from it. The two real alerts had become
  incidents within four.
- **Splunk's key value store did not start on Linux 7.0,** which Ubuntu 24.04 on Azure now ships. It is
  MongoDB 8.0, which [refuses Linux 6.19 and later](https://jira.mongodb.org/browse/SERVER-121912).
  Splunk itself was healthy, and searched and alerted, but every input of the Splunk Add-on for Microsoft
  Security stopped with `KV Store initialization failed`. On Ubuntu's long-term kernel, 6.8, the store
  was ready and the incidents arrived within the minute. [02-splunk](../stacks/02-splunk/README.md) now
  builds its server on that kernel.

Later that day the server was built again from nothing, on that kernel, and nothing after it was done
by hand.

- **The server set itself up.** After `ldo-siem apply splunk`, Splunk 10.4.6 was running with its
  licence, its key value store ready, and the events app and both add-ons installed from the storage
  container.
- **`ldo-siem apply all` carried the new server's certificate across.** After 02-splunk it asked the
  server for the certificate it had made and kept it beside the old one, and 03-to-splunk gave it to the
  app registration in the same run. `ldo-siem certificate retire` then took the old server's away, and
  the app registration held one.
- **[06-splunk-addons](../stacks/06-splunk-addons/README.md) ran from end to end.** It made a Bastion in
  the server's network, signed in to the server as whoever ran Terraform, with a certificate from
  Microsoft Entra ID, ran the role, took the sign-in role away and deleted the Bastion. The role took 13
  seconds to make both accounts and the three inputs. Ten seconds later Splunk's index held the 101
  incidents of the last 30 days from Microsoft Graph, with their 790 alerts, and a minute after the role
  the five rows waiting in Sentinel's hub. Azure took eleven and a half minutes to make the Bastion and
  six to delete it.
- **A second apply of it changed nothing.** With the role at its first release, 1.0.0, the run took five
  seconds. Splunk's own log of requests held 6 writes to the add-ons from the first run and none from
  the second, which only read, and no input was started again.
- **The scan stopped the first try.** Terraform downloads a module's whole repository, and Trivy found a
  Containerfile among the tests of the module that runs the role. `.trivyignore.yaml` now lets that one
  file through, and says why.
- **Both routes out of Splunk worked on the new server, and one mark went all the way round again.**
  `ldo-siem prove events` found its line in `SplunkEvents_CL` after two minutes. `ldo-siem prove alerts`
  found its alert in `SplunkAlerts_CL` at once, and an incident four minutes later. As Sentinel raised
  that incident the add-ons brought it into Splunk's index: from Microsoft Graph with its alert, and
  from the hub as one row of `SecurityIncident` and one of `SecurityAlert`.
- **Splunk was stopped for eleven minutes and missed nothing.** Four minutes into the stop, Microsoft
  Sentinel raised an incident. A minute after Splunk was started again its index held that incident and
  its alert from Microsoft Graph, and within two the row of `SecurityIncident` and the row of
  `SecurityAlert` from the hub. Each was there once, and nothing indexed since the stop was there twice.
- **One command built an estate from nothing.** From a fresh clone, with the two add-ons beside the
  stacks and three settings kept, `ldo-siem apply all` built a second environment in 47 minutes: 113
  resources, and nothing done by hand between its first line and its last. On its way it kept the
  machine's address for the server's vault and storage account, uploaded the add-ons and the app for
  events once the server was built, restarted Splunk with them, kept the certificate the server had
  made, applied the server once more for Azure Monitor Agent when its rule was there, and ran the role
  through a Bastion in 14 seconds.
- **The same command again changed nothing.** A second `ldo-siem apply all` in that environment took 23
  minutes. The first five stacks said "No changes" in four of them, nothing was uploaded again, the
  certificate was already kept, and the role ran in 5 seconds. The rest was the Bastion.
- **One command proved four routes.** `ldo-siem prove all` wrote an event on the server and found it in
  `SplunkEvents_CL` two minutes later, posted an alert and found its incident after four, and then asked
  Splunk for that incident, which the add-ons had brought from Microsoft Graph and from Sentinel's hub.
  It took nine minutes and ended with 0.
- **An alert in [05-observability](../stacks/05-observability/README.md) fired and resolved with no
  help.** With `events_quiet_hours` at 1, "A Splunk server has stopped sending events" fired 66 minutes
  after the server's last event, and resolved 44 minutes after its next one.
- **An estate that only pushes took one command and seven minutes.** With `direction` set to `push` and
  no test server, `ldo-siem apply all` built 34 resources in three stacks. An alert posted to its webhook
  from a workstation was in `SplunkAlerts_CL` six minutes later, and Sentinel raised the incident two
  minutes after that. `ldo-siem status` said "off" for each route the direction leaves out.
- **An estate that only pulls took the same.** With `direction` set to `pull`, it was 40 resources in
  three stacks. An incident raised by hand in its Sentinel was in `SecurityIncident` three minutes later,
  and `ldo-siem hub read` then read it off `evh-sentinel` as Splunk would, with its mark. No Splunk read
  that hub, and `ldo-siem status` said so: one arrived and none was read.
- **In the estate built from nothing, the hub carried the incident and Microsoft Graph did not.**
  `ldo-siem prove all` found its event after two minutes, its incident after four, and that incident in
  Splunk from Sentinel's hub. Nothing had connected that workspace to the Defender portal, so Sentinel
  made the incident itself and Graph never held it. The command ended with 1, and now says why at once
  where it used to wait.
- **A destroy of everything stopped at a rule, and now does not.** `ldo-siem destroy all` took that
  estate down as far as [04-to-sentinel](../stacks/04-to-sentinel/README.md), where Azure would not
  delete the rule the server's agent fetched while the server was still on it. `destroy` now takes the
  test server off that rule first, and the same command then took down the rest.
- **A button in GitHub built an estate.** [Deploy](../.github/workflows/deploy.yml), started by hand for
  a new environment, signed in with OpenID Connect, took its one setting from a repository variable and
  applied four stacks in eleven and a half minutes: 44 resources, each stack past the Terraform policies,
  tflint, trivy and the Conftest policies before its plan was applied. A plan from a workstation then
  found all of it in the state: nothing to add, and only the two tags that say where a stack was
  deployed from to change. `ldo-siem destroy all` took it down from there.
- **It took four tries.** The action's installer reads a Terraform version as the start of one and found
  no 1.17.3, it knows a stack by its folder's name without the number, and the state account was once
  slower to let the runner in than the action waits. The workflow now installs Terraform as CI does,
  names the stacks that way and waits 75 seconds.
- **Splunk followed Sentinel through a close.** With the app
  [siembiosis_incidents](../stacks/03-to-splunk/README.md#incidents-kept-in-step) on the server, one run
  of its search by hand put the day's seven incidents in the lookup. `ldo-siem prove sync` then raised
  an incident in Sentinel, and the lookup held it as New seven minutes later. It closed the incident in
  Sentinel as a benign positive, lowered its severity and gave it an owner, and five minutes after that
  the lookup said the same of all four.
- **A change made in Splunk was made in Sentinel, and Sentinel's own change stood.** 04-to-sentinel was
  applied with `sync_back`. Its first apply was refused, since Azure takes no pattern in a trigger's
  schema, and its second built the Logic App, its role and its rule. Posted by hand from the test
  server, the Logic App reopened an incident, did nothing with the same change again, cancelled a change
  against a state Sentinel no longer had, answered 400 to a status that is not one, and failed at its
  first step, changing nothing, for an incident id that was a path. `ldo-siem prove sync` then ran the
  whole of it in 24 minutes. Asked in Splunk to reopen the incident, Sentinel said so 77 seconds later,
  and Splunk's lookup three minutes after that. With the incident then changed in Sentinel and a close
  asked for in Splunk before Splunk had heard, the Logic App cancelled the close, Splunk marked its
  change overtaken six and a half minutes later, and Sentinel still said what it had been given.
- **A change that failed raised an incident, and a new address reached Splunk.** A change with an id
  that was not one failed at the Logic App, and `Splunk incident change not made` raised an incident
  seven minutes later. `ldo-siem webhook rotate --for incidents` gave the test server's Splunk the new
  address, and the next change asked for there was made in Sentinel through it. An apply of
  04-to-sentinel that changed nothing left the search switched on.

## Still to prove

- A raw Defender event in Splunk's index, through the add-on. The other two kinds are there.
- Azure Monitor Agent on a server outside Azure, through Azure Arc.
- Either sender on Windows.
- Alerts through Logic App Standard, on a private address.
- The other alerts in [05-observability](../stacks/05-observability/README.md) firing, and any of
  them emailing. One has fired and resolved. The estate it fired in gives the action group no address.
- `ldo-siem stream set` and `remove` against a real tenant. `show` has run against one, and said that
  Defender streams nothing out of it. The tests of the other two play Azure.
- An estate with `direction` set to `pull`, read by a Splunk. Its hub was read as Splunk would.
- The app for incidents on a Splunk that is not the test server, or reading an index other than `main`.
- `sync_back` asked for by somebody who is not an admin in Splunk, and with a webhook allow list, as
  Splunk Cloud keeps one. A change that is sent three times and given up on.
