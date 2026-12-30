# 03-to-splunk

This stack deploys everything that carries data from Microsoft to Splunk: incidents, raw Microsoft
Defender XDR events, and the Microsoft Sentinel tables you select. Splunk authenticates to every route
as one app registration, with a certificate.

## What it deploys

| Resource | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-003` | `libre-devops/rg/azurerm` | Contains every resource below except the app registration. |
| App registration `sp-<short>-<loc>-<env>-splunk` | `libre-devops/service-principal/azuread` | The identity Splunk authenticates as, with a certificate. Its only Microsoft Graph permission is `SecurityIncident.Read.All`. |
| Event Hubs namespace, with the hub `evh-defender` | `libre-devops/event-hubs/azurerm` | Shared access keys are disabled. Splunk has its own consumer group, and each hub retains events for 7 days. |
| `Azure Event Hubs Data Receiver` on each hub | `libre-devops/role-assignment/azurerm` | Assigned to the app registration. |
| The hub `evh-sentinel`, and a data export rule on the workspace | `libre-devops/log-analytics-data-export/azurerm` | Deployed only when `sentinel_tables` is set. |
| A private endpoint to the hubs | `libre-devops/private-endpoint/azurerm` | Deployed only with `private_endpoint` or `test_server_enabled`. |
| A storage account for Defender | `libre-devops/storage-account/azurerm` | Deployed only with `defender_storage_enabled`. |

## How it works

Every connection is outbound from Splunk's network. Splunk's add-ons authenticate as the app
registration and pull each route:

| Route | Path | Read by |
| --- | --- | --- |
| Incidents | Microsoft Graph | The Splunk Add-on for Microsoft Security, through a Microsoft 365 Defender Incidents input |
| Raw Defender events | Defender streams them to the hub `evh-defender` | The same add-on, through a Microsoft Defender Event Hub input |
| Sentinel tables | A data export rule on the workspace sends the tables in `sentinel_tables` to the hub `evh-sentinel` | The Splunk Add-on for Microsoft Cloud Services, through an Azure Event Hub input |

The same app registration can also authenticate the route that sends Splunk's raw events to Sentinel
from a server without Azure Arc. [04-to-sentinel](../04-to-sentinel/README.md#events) looks it up by
name.

[The design](../../docs/design.md#microsoft-to-splunk) describes each route in detail.

## Prerequisites

- A role that can grant admin consent for the whole tenant, such as Privileged Role Administrator. The
  app registration and its permission require it.
- Splunk's public certificate. The Splunk team generates the key pair and keeps the private key.
- [01-platform](../01-platform/README.md), deployed in the same region, if Sentinel tables are exported.
- An account that is a Security Administrator and also holds Contributor on the Event Hubs namespace,
  to enable Defender's streaming.

## Deployment

### 1. Register Splunk's public certificate

The Splunk team generates the key pair, keeps the private key and provides the certificate.
`./ldo-siem certificate rotate` stores the certificate in the environment's settings and applies the
stack.

```sh
./ldo-siem certificate rotate splunk.crt.pem
```

The test server that `02-splunk` deploys generates its own key pair, and the same command retrieves
that server's certificate when it is run without a file. `test_server_enabled` gives the test server a
private endpoint to the hubs. The stack looks up the server's network by name, so no resource id is
copied between stacks.

```sh
./ldo-siem set test_server_enabled true
./ldo-siem certificate rotate
```

### 2. Enable Defender's streaming

Streaming is a tenant setting, so Terraform does not manage it. Sign in with `az login` as a Security
Administrator who also holds Contributor on the namespace. The command looks up the namespace by name
and configures Defender to stream to `evh-defender`.

```sh
./ldo-siem stream set
```

`./ldo-siem stream show` lists what the tenant streams, and the destination of each stream.

### 3. Verify what reaches the hub

This check reads the hub directly and does not involve Splunk. Your own account needs
`Azure Event Hubs Data Receiver` for it.

```sh
python3 -m pip install azure-eventhub azure-identity
./ldo-siem hub read
```

The command reads `evh-defender` unless you name the other hub, as in
`./ldo-siem hub read evh-sentinel`. When public network access to the hubs is disabled, run it from the
network that has the private endpoint.

### 4. Configure the Splunk add-ons

Give the Splunk team the `splunk_settings` output. In the Splunk Add-on for Microsoft Security they add
an account with their certificate, a Microsoft 365 Defender Incidents input and a Microsoft Defender
Event Hub input. The Ansible role
[`libre_devops.splunk_microsoft_addons`](https://github.com/libre-devops/ansible-role-splunk-microsoft-addons)
configures all three from those settings, without the use of Splunk Web. On the test server,
[06-splunk-addons](../06-splunk-addons/README.md) runs the role.

### 5. Export Sentinel tables (optional)

Exporting Sentinel tables requires [01-platform](../01-platform/README.md), in the same region.

```sh
./ldo-siem set sentinel_tables '["AuditLogs", "SigninLogs"]'
./ldo-siem apply to-splunk
```

The Splunk team reads `evh-sentinel` with the Splunk Add-on for Microsoft Cloud Services: an Azure
account with the same certificate, and an Azure Event Hub input that keeps the default sourcetype,
`mscs:azure:eventhub`. [Limitations](#limitations) lists what a data export rule does and does not
export.

## Incident synchronisation

Microsoft Sentinel is the leader and Splunk is the follower. With `SecurityIncident` among
`sentinel_tables`, every change Sentinel makes to an incident reaches Splunk as a row from
`evh-sentinel`. The Splunk app in
[splunk-server/siembiosis_incidents](splunk-server/siembiosis_incidents/default) holds the latest state
of each incident in a KV store lookup, so a closure, a new severity or a new owner in Sentinel appears
in Splunk a few minutes later:

```
| inputlookup siembiosis_incidents
```

| Field | Contents |
| --- | --- |
| `siem`, `workspace`, `incident` | Where the incident is held: `sentinel`, the workspace's name, and the incident's id in that workspace. Together they form the key |
| `number`, `title`, `url` | The incident's number and title in Sentinel, and the address that opens it |
| `status` | `New`, `Active` or `Closed` |
| `classification`, `classification_reason` | Why the incident was closed, such as `BenignPositive` and `SuspiciousButExpected`. Empty until it is closed |
| `severity` | `Informational`, `Low`, `Medium` or `High` |
| `owner`, `owner_name` | The assignee's sign-in name, in lower case, and the assignee's name. Empty when the incident is unassigned |
| `created`, `modified`, `modified_by` | When Sentinel created the incident, when it last changed, and who or what changed it |
| `provider_incident` | The incident's number in the Defender portal, where the workspace is connected to it. It matches `id` in what the Splunk Add-on for Microsoft Security reads from Microsoft Graph |

`ldo-siem apply all` and `ldo-siem server upload` install the app on the test server. On your own
Splunk deployment, the Splunk team packages the folder and installs it on the search head that has the
add-on's index:

```sh
tar -czf siembiosis_incidents.tgz -C stacks/03-to-splunk/splunk-server siembiosis_incidents
```

The app contains three saved searches:

| Saved search | Runs | Purpose |
| --- | --- | --- |
| `SIEMbiosis: keep incidents in step` | Every five minutes | Reads the rows Splunk indexed in the last day, and writes each state that is newer than the one the lookup holds |
| `SIEMbiosis: read every incident again` | Manually | Populates the lookup from every row in the index. Run it once, after the app is installed |
| `SIEMbiosis: send changes to Microsoft Sentinel` | Not until it is enabled | Sends changes for two-way synchronisation: see [Requesting a change from Splunk](#requesting-a-change-from-splunk) |

The app reads the rows from the index `main`. If the input writes to another index, set that index in
the macro `siembiosis_incidents_source`, in the app's `local/macros.conf`. On the test server,
`ldo-siem` writes that file from `splunk_index`.

Because Sentinel is the leader, a change made directly to the lookup is not sent to Sentinel, and the
next change in Sentinel overwrites it. `./ldo-siem prove sync` tests the synchronisation end to end on
the test server.

### Requesting a change from Splunk

With [`sync_back`](../04-to-sentinel/README.md#incident-changes), which is off by default, the
synchronisation is two-way: a change requested in Splunk is applied in Sentinel. Read the incident's
row from the lookup, set the fields to the values you want, and pass the row to the macro:

```
| inputlookup siembiosis_incidents where number=42
| eval status="Closed", classification="BenignPositive", classification_reason="SuspiciousButExpected"
| `siembiosis_incidents_change`
```

The fields `status`, `classification`, `classification_reason`, `severity` and `owner` can be changed.
An owner is a sign-in name, or empty to leave the incident unassigned. The macro returns the change it
recorded, or the reason it recorded none: a closed incident requires a classification, and a status
must be one that Sentinel has.

The incidents lookup does not change at this point, because it holds what Sentinel reports. The change
is recorded in a second lookup, and appears in the first once Sentinel has applied it and exported the
incident again. Expect that to take between four and eight minutes from the request:

```
| inputlookup siembiosis_incident_changes
```

| `state` | Meaning |
| --- | --- |
| `waiting` | Recorded, and not sent yet. The search `SIEMbiosis: send changes to Microsoft Sentinel` sends it within five minutes |
| `sent` | Sent, and Sentinel has not yet returned the incident with the change. The change is sent again after twenty minutes, three times in all |
| `done` | The incidents lookup holds the requested values |
| `overtaken` | The incident was changed in Sentinel after Splunk last received it, and that change takes precedence. Request the change again if it is still wanted |
| `replaced` | A later change to the same incident was requested before this one was applied |
| `gave up` | Sent three times, and never confirmed. The Logic App's run history gives the reason |

Each row also records the requested values, the values the incidents lookup held at the time, in the
fields prefixed `was_`, and who made the request and when.

By default only the roles `admin` and `sc_admin` can request a change. Write access to the changes
lookup is what authorises a change to an incident in Sentinel. To allow an analyst role to request
changes, grant it write access to `collections/siembiosis_incident_changes` in the app's `local.meta`.

The sending search has no address and no schedule until
[04-to-sentinel](../04-to-sentinel/README.md#incident-changes) is applied with `sync_back` and the
Splunk team enables the search. Until then a requested change is recorded and is not sent.

[The design](../../docs/design.md#incident-synchronisation) describes the synchronisation in both directions.

## Settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `splunk_certificate`, `splunk_second_certificate` | none | The public certificates, as PEM text. `./ldo-siem certificate rotate` stores them. Without one, nothing can authenticate as the app registration. |
| `event_hub_public_network_access_enabled` | `true` | `false` restricts the namespace to private endpoints and Microsoft's trusted services. Defender's events and the Sentinel tables still arrive. |
| `event_hub_retention_days` | `7` | How long a hub retains an event, which is how long Splunk can be unavailable without losing one. |
| `sentinel_tables` | none | The Sentinel tables to export. A table that Splunk writes to is rejected. |
| `private_endpoint` | none | The subnet and virtual network from which Splunk reaches the hubs, for your own Splunk deployment. |
| `test_server_enabled` | `false` | Set to `true` when `02-splunk` is applied in this environment. Its server gets the private endpoint, in that stack's network. |
| `event_hub_keys_enabled` | `false` | Enables the namespace's shared access keys. Splunk never needs them. |
| `defender_storage_enabled` | `false` | Deploys a storage account for Defender to stream to instead. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The name prefix, the region code and the region. Keep them identical in every stack: the stacks look each other up by name. |

## Outputs

| Output | Contents |
| --- | --- |
| `splunk_settings` | What the Splunk team enters in the add-ons: the tenant id, the client id, the Event Hubs namespace, the hub names and the consumer group. None of it is secret. |
| `splunk_identity` | The client id and object id of the app registration Splunk authenticates as. |
| `defender_stream_target` | Where Defender streams to: the resource ids `ldo-siem stream set` uses. |

## Operations

### Rotating the certificate

A certificate expires, so the app registration holds two: one can be replaced without an interruption,
because Splunk can authenticate with either.

1. The Splunk team generates a new key pair and provides the certificate. On the test server that
   `02-splunk` deploys, `./ldo-siem certificate new` generates it, and keeps the key pair in use
   alongside it.
2. `./ldo-siem certificate rotate splunk.crt.pem` adds the new certificate alongside the existing one
   and applies the stack. Without a file, the command uses the test server's certificate.
3. The Splunk team switches the add-ons' account to the new key pair at a time that suits them. Anyone
   who runs Vector with the old certificate does the same.
4. `./ldo-siem certificate retire` removes the older certificate and applies the stack. From then on,
   authentication with it is rejected.

`./ldo-siem certificate list` shows the stored certificates, the expiry date of each, and whether the
app registration holds it. A file that contains a private key is rejected: only the certificate leaves
Splunk.

Where [05-observability](../05-observability/README.md) is deployed, both commands apply that stack as
well. Its alert reports a certificate from 30 days before its expiry until the certificate is retired.

### Removing Defender's stream

To stop Defender's streaming, run `./ldo-siem stream remove`.

Defender retains the setting after its hub is deleted. `./ldo-siem destroy to-splunk` and
`./ldo-siem destroy all` therefore stop the stream to this environment's namespace before they destroy
the stack, and report that they did. A stream to any other destination is left alone. Stopping a stream
requires the Security Administrator role: without it the destroy continues, and reports that the stream
could not be checked.

## Limitations

- **A data export rule exports new data only.** A new rule can take half an hour to start, and it
  exports what arrives from then on, never what is already in the table.
  [Some tables cannot be exported](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-data-export#unsupported-tables),
  and Azure charges for each GB exported.
- **Hub retention bounds an outage.** A hub retains an event for `event_hub_retention_days`, 7 by
  default. Events that Splunk has not read by then are lost.
- **Defender's streaming is outside Terraform.** It is a tenant setting, and Defender retains it after
  the hub is deleted. `./ldo-siem destroy` stops the stream first, where it is run by a Security
  Administrator.
- **Incident synchronisation depends on the export.** The Splunk app reads rows of `SecurityIncident`,
  so that table must be among `sentinel_tables`.
