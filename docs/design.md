# Design

SIEMbiosis brings other SIEMs and log sources into Microsoft Sentinel. Microsoft Sentinel is the
destination: a source's data reaches the workspace over a route that Terraform deploys, and nothing
flows back to the source. A source is either pulled, when Microsoft Sentinel fetches its data, or it
pushes, when the source sends it. [AWS](#aws-to-sentinel) has a route of each kind.

Splunk is the first source, and the one exception to that direction. Splunk is ubiquitous, and an
organisation that adopts Microsoft Sentinel usually keeps Splunk in service beside it, so Microsoft's
incidents and events are carried to Splunk as well, and the state of each incident is kept synchronised.
Splunk has five routes, two into Microsoft Sentinel and three to Splunk. Three principles shaped every
route:

- **Minimal work for the source's team.** The Splunk team installs two of Splunk's own add-ons and one
  small app, adds a webhook to the alerts they select, and lists the sourcetypes to send. They transform
  nothing.
- **Data is shaped in one place.** That place is the data collection rule's
  [KQL transformation](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-transformations),
  in Terraform. Every other component only transports the data.
- **A managed identity where the products support one**, then a certificate, then a client secret.

![Five routes. Two go from Splunk into Microsoft Sentinel: alerts through a webhook and a Logic App, and events through files that an agent on the Splunk server reads. Three go from Microsoft to Splunk: Sentinel tables through a data export rule and Event Hubs, raw Defender events through an Event Hub, and incidents through Microsoft Graph.](diagrams/export/siembiosis-Routes.svg)

The diagrams are the pages of [docs/diagrams/siembiosis.drawio](diagrams/siembiosis.drawio), and the
[README](../README.md#diagrams) lists them.

## Splunk to Sentinel

### Alerts

Each alert the Splunk team selects has a webhook action that calls a Logic App. The Logic App adds the
time and its run id, and posts the alert to the
[Logs Ingestion API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview)
with its managed identity. An analytics rule on `SplunkAlerts_CL` raises the incident, with the
severity and the user, host and address that the Splunk search returned. A second rule raises an
incident when an alert could not be written.
[Splunk's webhook action](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.6/configure-alert-actions/use-a-webhook-alert-action)
has three constraints:

- It sends the first result only, so each alert must be set to trigger once for each result.
- It has a URL and no authentication. The Logic App's URL is therefore signed, and its callers are
  restricted by address.
- Splunk Enterprise allows it to call any address until you
  [enable its allow list](../stacks/04-to-sentinel/README.md#alerts). Splunk Cloud Platform enables the
  list by default.

### Events

Splunk Enterprise's
[Ingest Actions](https://help.splunk.com/en/data-management/onboard-data-to-splunk-enterprise/get-data-in/10.6/improve-the-data-input-process/use-ingest-actions-to-improve-the-data-input-process)
can write a copy of selected events to a folder on the server that parses them, which Splunk Enterprise
has [supported since 9.3](https://lantern.splunk.com/Platform_Data_Management/Optimize_Data/Using_file_system_destinations_with_file_system_as_a_buffer).
The Splunk team installs a small app that names the folder and lists the sourcetypes. Each line in the
folder is one complete event as JSON, with its time, host, source and sourcetype. An agent on the same
server reads the folder and posts the lines to Azure over HTTPS. The files are the buffer: while Azure
is unreachable, they wait on disk.

The agent runs where Splunk runs, so on-premises when Splunk is. Splunk Cloud Platform cannot write
files, so there the events must pass through a heavy forwarder of your own.

[04-to-sentinel](../stacks/04-to-sentinel/README.md) deploys these two routes.

## AWS to Sentinel

AWS is the second source, and its two routes show the two methods any source can use. Both end in a
table that Microsoft Sentinel's own content for AWS already reads, so nothing downstream depends on the
method. [07-aws-to-sentinel](../stacks/07-aws-to-sentinel/README.md) deploys both, in AWS and in Azure.

![Two routes from AWS into Microsoft Sentinel. Pull: CloudTrail writes log files to an S3 bucket, the bucket notifies an SQS queue, and Microsoft Sentinel's connector reads the queue and fetches each file into the table AWSCloudTrail, signing in to AWS as a role through Microsoft's identity provider. Push: GuardDuty puts a finding on EventBridge, a rule invokes a Lambda function, and the function exchanges a token from AWS for one from Microsoft Entra ID and posts the finding to a data collection rule, which writes the table AWSGuardDuty.](diagrams/export/siembiosis-AWS.svg)

| | Pull | Push |
| --- | --- | --- |
| Who opens the connection | Microsoft Sentinel, to AWS | AWS, to Azure |
| What runs in AWS | Nothing: a trail, a bucket and a queue | A rule and a function |
| What it suits | Logs that AWS writes to a bucket as files, in volume: CloudTrail, VPC flow logs, CloudWatch logs | Events that AWS raises one at a time and that matter at once: findings and state changes |
| Delay | The minutes AWS takes to write a file, then the connector's next read | The time the function takes to run |
| Who shapes the data | Microsoft Sentinel's connector, for the log types it supports | The data collection rule's KQL, for any event |
| What can be lost | Nothing while the queue holds its messages, for up to 14 days | Nothing while the failed-events queue holds what the function could not deliver, for up to 14 days |

### Pull: CloudTrail events

A trail writes the account's management events to a bucket as compressed files. The bucket sends a
message to a queue for each file. Microsoft Sentinel's
[Amazon Web Services S3 connector](https://learn.microsoft.com/en-us/azure/sentinel/connect-aws) reads
the queue, fetches the file and writes its events to `AWSCloudTrail`.

Microsoft Sentinel holds no AWS key. It presents a token from Microsoft's identity provider, and AWS
hands it a role that can read the one queue and fetch the one bucket's files. The role's trust admits
only that provider, only Sentinel's audience, and only a session named after this workspace, so another
tenant's Sentinel cannot use it.

### Push: GuardDuty findings

An EventBridge rule selects GuardDuty's findings and invokes a function for each. The function posts
the event unchanged to the Logs Ingestion API, and the data collection rule's KQL shapes the finding
into `AWSGuardDuty`. This is the principle the Splunk routes follow: the component that transports the
data shapes nothing.

The function holds no Azure secret. AWS issues it a short-lived
[web identity token](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_outbound.html)
that names the role it runs as. Microsoft Entra ID
[exchanges](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation) that
token for one as a managed identity, which trusts this account's issuer and this one role, and whose
only permission is to send rows to the one rule. Giving out such tokens is a setting of the whole AWS
account, so the stack reads the setting and does not change it.

GuardDuty findings also reach `AWSGuardDuty` by pull, through the same connector, when GuardDuty exports
them to a bucket. Pull needs a key in AWS Key Management Service for that export, and repeats of a
finding arrive every six hours. Push is used here because a finding is one event that matters when it
is raised.

## Microsoft to Splunk

Splunk is the one source that also receives Microsoft's data. Splunk pulls each of the three routes with
one of its own add-ons, and both add-ons authenticate as the same app registration.

### Sentinel tables

A Log Analytics
[data export rule](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-data-export) sends
the tables you list to an Event Hub in the workspace's region. It exports data from the moment the rule
is created, and nothing older. The
[Splunk Add-on for Microsoft Cloud Services](https://splunkbase.splunk.com/app/3110) reads the hub. The
app registration holds the `Azure Event Hubs Data Receiver` role.

### Raw Defender events

Defender XDR's
[streaming API](https://learn.microsoft.com/en-us/defender-xdr/streaming-api-event-hub) sends its
advanced hunting tables to an Event Hub of its own, and the
[Splunk Add-on for Microsoft Security](https://splunkbase.splunk.com/app/6207) reads it, with the same
role.

### Incidents

The Splunk Add-on for Microsoft Security also polls Microsoft Graph for Defender XDR incidents.
Microsoft Sentinel's incidents are returned by the same API once the workspace is
[connected to the Defender portal](https://learn.microsoft.com/en-us/graph/alertsv1-alertsv2-migration).
The app registration holds the `SecurityIncident.Read.All` permission.

[03-to-splunk](../stacks/03-to-splunk/README.md) deploys these three routes.

## Connection model

Every route is either a pull or a push, and the terms have one meaning throughout:

- **Pull.** The side that wants the data opens the connection and requests it.
- **Push.** The side that holds the data opens the connection and sends it.
- **Synchronisation.** One item held in the same state on both sides. It requires a pull and a push for
  the same item, and a rule for which side prevails.

**Every connection between Microsoft's cloud and Splunk is outbound from Splunk's network.** Splunk
pushes to Microsoft and pulls from Microsoft. Nothing in Microsoft's cloud connects to Splunk, so Splunk's network
needs outbound access over TLS and no inbound access.

![Five connections, each opened from Splunk's network. Splunk's webhook pushes alerts to a Logic App, and the agent on its server pushes events to a data collection endpoint. Splunk's add-ons pull Sentinel tables from Event Hubs, raw Defender events from an Event Hub and incidents from Microsoft Graph. Inside Microsoft's cloud, the Logic App and the endpoint write to Sentinel's tables, and the data export rule and Defender write to the hubs. There is no inbound connection to Splunk's network.](diagrams/export/siembiosis-Connections.svg)

| Route | Model | Opened by | Destination | Port | Authentication |
| --- | --- | --- | --- | --- | --- |
| Splunk alerts to Sentinel | Push | Splunk, as each alert fires | The Logic App's signed address | 443 | The signature in the address, from the addresses you list |
| Splunk events to Sentinel | Push | The agent on Splunk's server | The data collection endpoint | 443 | The server's managed identity, or with Vector the app registration's certificate |
| AWS CloudTrail events to Sentinel | Pull | Microsoft Sentinel's connector, on a timer | The queue and the bucket in AWS | 443 | A role in AWS, handed to a token from Microsoft's identity provider for a session named after the workspace |
| AWS GuardDuty findings to Sentinel | Push | The function in AWS, as each finding is raised | The data collection endpoint | 443 | A managed identity, by a token AWS issues for the function's role |
| Incident changes to Sentinel, with `sync_back` | Push | Splunk, every five minutes while a change is due | A second Logic App's signed address | 443 | The signature in the address, from the addresses you list |
| Sentinel tables to Splunk | Pull | Splunk's add-on, as a held connection | The Event Hub the export rule writes to | 443 or 5671, by the input's Transport Type | The app registration's certificate, with `Azure Event Hubs Data Receiver` |
| Raw Defender events to Splunk | Pull | Splunk's add-on, as a held connection | The Event Hub Defender writes to | 5671, or 443 through a proxy | The same certificate and role |
| Incidents to Splunk | Pull | Splunk's add-on, on a timer | Microsoft Graph | 443 | The same certificate, with `SecurityIncident.Read.All` |

Each boundary is also a [Terraform policy](../policies/README.md). A plan that opens an inbound path to
Splunk's network, gives Splunk write access where it should only read, or opens a Logic App to any
caller is reported.

Three further pushes stay inside Microsoft's cloud: Defender to its Event Hub, the data export rule to
its Event Hub, and the Logic App to the Logs Ingestion API. An Event Hub converts Microsoft's push into
Splunk's pull. Microsoft writes when it has data, Splunk reads when it is able to, and the hub retains
what Splunk has not yet read for `event_hub_retention_days`.

### Deployment modes

Splunk's two directions share [01-platform](../stacks/01-platform/README.md) and nothing else, so either
can be deployed without the other. The `direction` setting selects which, and
[`ldo-siem apply`](../README.md#deploying-locally) deploys only the stacks it needs.

| `direction` | What it carries | Stacks |
| --- | --- | --- |
| `push` | Splunk's alerts and events, into Sentinel. Nothing is read from Microsoft | 01, 04, 05 |
| `pull` | Microsoft's incidents and events, to Splunk. Nothing is written to Sentinel | 01, 03, 05, and 06 with the test server |
| `both`, the default | Both. Each platform sees what the other detected, and neither changes what the other holds unless [`sync_back`](#incident-synchronisation) is enabled | All of them |

Within a direction, each route has its own switch: `sentinel_tables` for the tables,
`azure_monitor_agent_enabled` and `vector_identity` for the events, and the webhook for the alerts,
which is active only on the alerts the Splunk team adds it to.

## Incident synchronisation

One platform is the leader and the other is the follower. The leader's state of an incident is copied
to the follower. Microsoft Sentinel is the leader and Splunk is the follower. Two-way synchronisation is
an option, `sync_back`, and is off by default: with it, a change requested in Splunk is applied in
Sentinel as well.

The synchronised fields are an incident's status, its classification and classification reason, its
severity and its owner. Comments are not synchronised.

![Incident synchronisation in seven steps. Microsoft Sentinel writes a row to the SecurityIncident table on every change to an incident. The data export rule sends the row to an Event Hub, and the Splunk Add-on for Microsoft Cloud Services reads it. A scheduled search in Splunk keeps each incident's latest state in a lookup. With sync_back, which is optional and off by default, an analyst requests a change in Splunk, a scheduled search posts each change that is due to a second Logic App, and the Logic App applies it only while Sentinel still holds the state Splunk saw. A failed run raises an incident in Sentinel.](diagrams/export/siembiosis-Sync.svg)

### Sentinel to Splunk

Microsoft Sentinel writes a row to `SecurityIncident` each time an incident changes, the data export
rule sends the row to the Event Hub, and Splunk's add-on indexes it. The Splunk app
[siembiosis_incidents](../stacks/03-to-splunk/README.md#incident-synchronisation) completes the path.
Every five minutes a scheduled search reads the rows Splunk indexed in the last day, and writes each
incident's latest state to a lookup of the same name, which any search or dashboard can read. The app
opens no connection: it requests nothing further from Microsoft and sends nothing to it.

- **The lookup is Splunk's record of the incident.** Splunk has no incident object of its own without
  Splunk Enterprise Security.
- **An older row never overwrites a newer state.** A row is ignored when the lookup already holds a
  later change, so rows can arrive late, twice or out of order.
- **Splunk recovers from an outage without intervention.** Each run reads a day of rows, and the hub
  retains what Splunk has not read for `event_hub_retention_days`.
- **The key is the platform, the workspace and the incident's id in that workspace.** Two workspaces
  never collide in the lookup, and neither would a third platform.
- **`SecurityIncident` must be among `sentinel_tables`.** Microsoft Graph is not used for
  synchronisation: it returns a workspace's incidents only when the workspace is connected to the
  Defender portal, and the table holds them in either case.

### Splunk to Sentinel

With `sync_back`, a change requested in Splunk is applied in Microsoft Sentinel. It is a push, so the
connection is still outbound from Splunk's network, and it requires `direction` to be `both`: the
change leaves through [04-to-sentinel](../stacks/04-to-sentinel/README.md#incident-changes), for an
incident that Splunk learnt of through 03-to-splunk.

1. **An analyst requests a change in Splunk.** They run the macro `siembiosis_incidents_change` over
   the incident's row of the lookup. The lookup itself is not changed: it continues to hold what
   Sentinel reports. The request is stored in a second lookup, `siembiosis_incident_changes`, with the
   state the first lookup held for the incident at that moment.
2. **A scheduled search sends it.** Every five minutes each change that is due is posted to a second
   Logic App through Splunk's webhook action, one change per call.
3. **The Logic App applies it while Sentinel still holds the state Splunk saw.** It reads the incident
   and compares its status, classification, severity and owner with the state Splunk saw. When they
   match, it writes the change. When they differ, the incident was changed in Sentinel after Splunk
   last received its state, and the run ends as cancelled. This is the conflict rule: Sentinel is the
   leader, so its change stands.
4. **Splunk learns the outcome from what Sentinel exports.** The change Sentinel made is a new row of
   `SecurityIncident` like any other, and reaches the lookup the same way. A change is `done` when the
   lookup holds the requested state, `overtaken` when it holds a state other than the one seen at the
   time of the request, and `replaced` when a later change was requested for the same incident first.
   Nothing in Microsoft's cloud calls Splunk to report the result.

The following properties hold:

- **A change is sent until it takes effect.** Splunk's webhook action does not wait for a response, so
  a change that has not taken effect is sent again twenty minutes later, three times in all, and then
  ends as `gave up`. Sending the same change twice is harmless: the second time, Sentinel already
  holds the requested state.
- **A concurrent change is not overwritten.** The Logic App writes with the etag it read, so if the
  incident changes in Sentinel between the read and the write, Sentinel rejects the write. The run
  fails, and the change is compared with Sentinel's new state the next time it is sent.
- **Splunk's own credentials remain read-only.** The Logic App changes the incident, as its own managed
  identity, with a custom role that reads and writes incidents and nothing else, assigned at the one
  workspace. Microsoft's built-in role for this task, Microsoft Sentinel Responder, also reads every
  table and runs playbooks.
- **A failed run raises an incident.** The analytics rule `Splunk incident change not made` monitors
  the Logic App. A cancelled run is not a failure and raises nothing.
- **Who can request a change is who can write to the lookup of changes.** That is an administrator in
  Splunk until the Splunk team grants an analyst role write access to it.

### Out of scope

- Splunk as the leader, with Microsoft Sentinel as the follower.
- Comments.
- Splunk Enterprise Security findings in place of the lookup.
- One Splunk sending changes to more than one workspace. Its scheduled search has one address.

## Authentication

| Route | With Azure Arc, or on an Azure virtual machine | Without it |
| --- | --- | --- |
| Splunk events to Sentinel | [Azure Monitor Agent](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-log-json), as the server's managed identity | [Vector](https://vector.dev/docs/reference/configuration/sinks/azure_logs_ingestion/), with a certificate or a client secret |
| Splunk alerts to Sentinel | The Logic App's managed identity | The same |
| Microsoft to Splunk | A certificate the server generates for itself. Only the public half leaves the server | The same, or a client secret |

The app registration holds up to two certificates, so Splunk moves from an old certificate to a new one
[without an interruption](../stacks/03-to-splunk/README.md#rotating-the-certificate).

Azure Monitor Agent authenticates only as the machine's
[own identity](https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-requirements),
which is why a server without one uses a different agent. Splunk's add-ons accept a certificate or a
client secret, and no managed identity.

## Private networking

There are two tiers, as in the
[Azure SOC Accelerator](https://github.com/libre-devops/azure-soc-accelerator/blob/main/docs/enterprise-tier.md).
The first uses Consumption Logic Apps on public endpoints. The second runs them as Logic App Standard
inside your own network. The private side opens the connections, and nothing connects inbound unless a
Microsoft service requires it.

| Route | Constraint | Approach |
| --- | --- | --- |
| Incidents to Splunk | Microsoft Graph and Microsoft Entra ID are public endpoints | Send Splunk's HTTPS traffic through your proxy, which the add-on supports |
| Raw Defender events to Splunk | A hub with public access disabled admits only [trusted services](https://learn.microsoft.com/en-us/azure/event-hubs/event-hubs-ip-filtering#trusted-microsoft-services), and Microsoft's list of them omits Defender | Disable public access with the trusted services exception enabled: Defender's events were still delivered. Monitor that they continue to arrive, and if they stop, stream to a [storage account](https://learn.microsoft.com/en-us/defender-xdr/streaming-api-storage) instead |
| Sentinel tables to Splunk | Data export cannot reach a hub with public access disabled | The same exception covers Azure Monitor. Splunk reads both hubs through a private endpoint |
| Splunk alerts to Sentinel | Splunk must resolve and reach the Logic App's private address | A private endpoint over VPN or ExpressRoute, with its DNS zone forwarded from on-premises |
| Splunk events to Sentinel | The agent needs outbound access to Azure | HTTPS through your proxy. [Azure Arc gateway](https://learn.microsoft.com/en-us/azure/azure-arc/servers/arc-gateway) reduces Arc's list to seven addresses, and Azure Monitor Agent adds the workspace's own |
| AWS CloudTrail events to Sentinel | Microsoft Sentinel's connector reads the queue and the bucket from Microsoft's network, and [its documentation](https://learn.microsoft.com/en-us/azure/sentinel/connect-aws) offers no private path and no address range to admit | The role is the control. It admits Microsoft's identity provider for this workspace's session and nobody else, and it can read one queue and fetch one bucket's files |
| AWS GuardDuty findings to Sentinel | The function must reach the data collection endpoint, and Microsoft Entra ID is a public endpoint | Run the function in a VPC, with the endpoint in an Azure Monitor private link scope, reached over a VPN or a private circuit between the two clouds. The function requests its token from Microsoft Entra ID through the VPC's NAT gateway |

The workspace and the data collection endpoint stay on public endpoints, with Microsoft Entra ID
authentication. An Azure Monitor private link scope would close them, but its DNS zones then resolve
every Azure Monitor resource on that DNS, so it is an option and not the default.

## Loop prevention

A table that Splunk writes to is never exported, and a sourcetype that came from Microsoft is never
forwarded. Without both rules, one event would circulate indefinitely, and each platform would charge
for it on every pass.

Incidents need a third rule, because Splunk reads every incident, including those its own alerts
raised. A Splunk alert about an incident that Defender already holds is stored in the table and raises
nothing.

With `sync_back`, a change makes one round trip and stops. The state Sentinel reports for an incident
is written to the lookup of incidents and nowhere else. Only a change that an analyst requested in
Splunk is stored in the lookup of changes, and only that lookup is sent. The change the Logic App makes
returns as a row like any other, is written to the lookup of incidents, and ends there.

## Monitoring

A route that stops raises no error. Splunk's certificate expires, and the one the test server generates
is valid for 180 days. A hub retains what Splunk has not read for 7 days and then discards it.
Defender's stream is a setting that can be removed. [05-observability](../stacks/05-observability/README.md)
therefore queries the workspace on a schedule, and emails when a route has stopped.

| What is monitored | What the alert reads | Why |
| --- | --- | --- |
| Splunk reading the hubs, and events reaching them | The namespace's incoming and outgoing message counts, sent to the workspace | A metric alert may not fire when a metric reports no data at all, and no data is the fault to detect. A query that sums the rows it finds returns a result in either case |
| A Splunk server sending events | When each server's last row arrived in `SplunkEvents_CL` | The event's own time can be old. Its arrival time cannot |
| Splunk authenticating | Microsoft Entra ID's sign-in logs for the app registration | It is the only trace Splunk leaves when it reads incidents from Microsoft Graph |
| Rows Azure rejected | The errors each data collection rule logs | A row that does not match the schema is dropped, and the log is the only record |
| Splunk's certificates | The expiry date of each, read from the certificate when the stack is applied | Nothing has to be looked up, and no date is entered by hand |
| The workspace | Azure Resource Health | Every other alert reads the workspace, so none of them can report that it is unavailable |

An alert for a route that has stopped must distinguish it from a route that is not in use. Each one
looks back two days for the last activity, and fires only where there was some. Two days is the longest
period Azure allows a rule to query, so a route that has been silent for longer raises nothing further.

Azure sends a namespace's metrics to a workspace as one figure for all its hubs, so the two hubs are
monitored as one. A Splunk that cannot reach the Logic App is not monitored: nothing in Azure knows
that an alert was raised.

Each Logic App's failed runs are monitored from [04-to-sentinel](../stacks/04-to-sentinel/README.md),
by an analytics rule that raises an incident: `Splunk alert not written`, and with `sync_back`,
`Splunk incident change not made`. `ldo-siem status` counts the same runs, and reports how often the
second Logic App cancelled a change because Sentinel's own change stood.

## Operations

The stacks are applied once. The tasks that follow are small and must be simple: a certificate that
expires, a setting that changes, an address that is exposed, a route that needs checking. One command,
`ldo-siem`, performs each of them. It is part of this repository because it works with the stacks' own
names and variables, and it needs only Python and the Azure CLI. The
[README](../README.md#the-ldo-siem-command) lists its commands.

| Task | Why it is a command |
| --- | --- |
| Stores each environment's settings in a file git ignores, and runs every plan and apply with them | Terraform removes whatever an apply does not supply. A setting that existed only in one shell is reverted by the next apply from another |
| Rotates Splunk's certificate in two steps: the new one is added beside the old one, then the old one is removed | The app registration holds two, so Splunk is never unable to authenticate. Doing it by hand involves two stacks in the right order |
| Reports whether each route is still carrying data | It runs the same checks as the alerts in [05-observability](../stacks/05-observability/README.md), on demand, with the same limits, and can distinguish the two hubs |
| Sends a marked alert or event through a route, and waits for it | It is the only way to confirm that a route works before Splunk has real data to send |
| Issues a new address for a webhook | The address is the secret. Terraform does not hold it, so no apply can change it |

It locates each resource by name, as the stacks do, so it never reads Terraform's state and needs no
stack's outputs.

## Validation

The design was deployed and exercised in Azure in December 2026. `./ldo-siem prove all` and
`./ldo-siem prove sync` repeat the end-to-end checks against any estate that has the test server.

### Validated configuration

| Component | Configuration |
| --- | --- |
| Splunk | Splunk Enterprise 10.4.6 on Ubuntu 24.04 with the 6.8 kernel, on a server with no public address |
| Splunk add-ons | Splunk Add-on for Microsoft Security 5.1.0 and Splunk Add-on for Microsoft Cloud Services 6.3.5, each authenticating with the certificate and configured through its REST interface |
| Microsoft | Microsoft Sentinel with Microsoft Defender XDR, in a Microsoft 365 E5 tenant, and Microsoft Sentinel alone, with no Defender product |
| Event agents | Azure Monitor Agent on an Azure virtual machine, and Vector with a certificate and with a client secret |
| Event Hubs | Shared access keys disabled, with public network access enabled and with it disabled, read through a private endpoint |
| Deployment | `ldo-siem` from a workstation and the Deploy workflow from GitHub, with `direction` set to `both`, `pull` and `push` |

### Observed latency

| Path | Observed |
| --- | --- |
| A Splunk alert, to an incident in Microsoft Sentinel | 3 to 8 minutes |
| A Splunk event, to `SplunkEvents_CL` | 2 to 4 minutes |
| A raw Defender event, to its Event Hub | 1 to 2.5 minutes |
| A table added to the data export rule, to its first rows in the hub | 3 minutes |
| A change to a Sentinel incident, to Splunk's lookup | 5 to 7 minutes |
| A change requested in Splunk, to the incident in Sentinel | 1 to 5 minutes |
| That change, back in Splunk's lookup as `done` | A further 3 minutes |
| A failed Logic App run, to its incident | Within 25 minutes |

### Resilience

- Splunk was stopped for eleven minutes while Sentinel raised an incident. After it restarted, the
  incident and its alert were indexed once each, from Microsoft Graph and from the hub.
- The Splunk server lost outbound connectivity to Azure for ten minutes. Azure Monitor Agent and Vector
  each delivered all 40 events written during that period, once each.
- Lines of 10,000 characters, accented and Japanese text, and JSON arrived intact.
- A call to the Logic App from an unlisted address was rejected, and so was a call to the previous
  address after a rotation.
- A Splunk alert built from an incident that came from Microsoft was stored and raised no incident.
- A change requested in Splunk against a state that Sentinel no longer held was cancelled, and
  Sentinel's state was unchanged. A request with an invalid status was rejected, and a request with a
  malformed incident id failed without changing anything.
- A second apply of every stack changed nothing, and the second run of the add-on role made no change
  in Splunk.

### Deployment time

| Estate | Resources | Time |
| --- | --- | --- |
| Every stack with the test server, from a new clone | 113 | 47 minutes |
| The same estate applied again | No change | 23 minutes, most of it the Bastion |
| `push` only, without the test server | 34 | 7 minutes |
| `pull` only, without the test server | 40 | 7 minutes |
| The Deploy workflow, four stacks | 44 | 11.5 minutes |

## Limitations

The following configurations have not been validated:

- A raw Defender event indexed in Splunk through the add-on. The route is validated as far as the
  Event Hub, and the add-on's input connects to the hub.
- Azure Monitor Agent on a server outside Azure, through Azure Arc.
- Either event agent on Windows.
- Alerts through Logic App Standard, on a private endpoint.
- `ldo-siem stream set` and `remove` against a tenant with a Defender product.
- A `pull` estate read by a production Splunk.
- The Splunk app for incidents on an index other than `main`.
- `sync_back` requested by a Splunk role other than an administrator, or through the webhook allow list
  that Splunk Cloud Platform enforces.
- Either AWS route against a live AWS account. Both are planned and tested with both clouds mocked.
- GuardDuty's own findings through the EventBridge rule, which needs GuardDuty enabled in the account.
- The AWS function in a VPC, sending through an Azure Monitor private link scope.

Each stack's README lists the limitations of what it deploys.

## Alternatives considered

| Alternative | Why it was not adopted |
| --- | --- |
| A Sentinel playbook that posts incidents to Splunk's HTTP Event Collector | It needs an inbound path to Splunk, and a collector token stored in Key Vault. It remains an option for a Splunk team that cannot install an add-on, and is not included |
| Microsoft Sentinel querying Splunk's search API | It needs an inbound path to Splunk, and an account there |
| Syslog for Splunk's events | It needs a second server to receive it, it does not carry the index, source or sourcetype, and by default Splunk truncates each event at 1,024 bytes |
| Microsoft's [Sentinel add-on for Splunk](https://splunkbase.splunk.com/app/5312) | It is archived, and [the API it calls](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-collector-api) has been out of support since 14 September 2026 |
| The built-in Microsoft Sentinel Responder role for the Logic App that changes incidents | It also reads every table and runs playbooks. A custom role with two actions is used instead |
