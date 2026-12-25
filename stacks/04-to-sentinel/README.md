# 04-to-sentinel

Everything that goes from Splunk to Microsoft Sentinel: the alerts the Splunk team picks, and the raw
events they pick. Take either or both. Apply [01-platform](../01-platform/README.md) first: it holds the
tables they land in.

## What it deploys

| What | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-004` | `libre-devops/rg/azurerm` | Holds everything below. |
| Logic App `logic-<short>-<loc>-<env>-004` | `libre-devops/logic-app-workflow/azapi` | Takes Splunk's webhook and writes the alert to `SplunkAlerts_CL`. Its runs are logged to the workspace. |
| `Monitoring Metrics Publisher` on the alerts' rule | `libre-devops/role-assignment/azurerm` | For the Logic App's managed identity, which can write alerts and do nothing else. |
| Analytics rule `Splunk alert` | `libre-devops/sentinel-alert-rule/azurerm` | Runs every minute and raises an incident for each alert. |
| Analytics rule `Splunk alert not written` | `libre-devops/sentinel-alert-rule/azurerm` | Raises an incident when the Logic App could not write an alert. |
| Data collection rule `dcr-<short>-<loc>-<env>-004` | `libre-devops/data-collection/azurerm` | Says which files Azure Monitor Agent reads on a Splunk server, and shapes each line into `SplunkEvents_CL`. |
| `Monitoring Metrics Publisher` on the events' rule | `libre-devops/role-assignment/azurerm` | Only with `vector_identity`. |

## Alerts

**1. Say where Splunk calls from.** Nobody can call the webhook until you do. Use the public addresses
of the search heads, or the `egress_ip_address` output of `02-splunk`.

```sh
export TF_VAR_splunk_ip_addresses='["203.0.113.10"]'
just apply to-sentinel
```

**2. Try it without Splunk**, from an address you listed. The sample becomes a row in `SplunkAlerts_CL`,
and then an incident.

```sh
curl -H 'Content-Type: application/json' -d @tests/samples/splunk-webhook.json "$(just webhook)"
```

**3. Give the Splunk team the address and the `splunk_settings` output.** `just webhook` prints the
address. It is signed, so hand it over as you would a password. On each alert they choose, they:

- add the **Webhook** action with that address
- set it to trigger **For each result**, because the webhook only ever sends the first one.

They also put the address on Splunk's allow list, in `alert_actions.conf`:

```ini
[webhook]
enable_allowlist = true
allowlist.sentinel = <webhook_allow_list>
```

If the address leaks, make a new one and hand that over. The old one stops working at once.

```sh
az rest --method post --body '{"keyType": "Primary"}' \
  --url "https://management.azure.com<logic_app_id>/regenerateAccessKey?api-version=2019-05-01"
```

### What the incident says

| Part | Comes from |
| --- | --- |
| Name | `Splunk: ` and the name of the Splunk search |
| Severity | `urgency` or `severity` in the result, otherwise `default_severity` |
| Account | `user` in the result |
| Host | `dest`, or `host` |
| IP address | `src_ip`, or `src` when it is an IPv4 address |
| Link | The results in Splunk |

These are the names in Splunk's Common Information Model. To use others, change
[splunk-alert.kql.tftpl](queries/splunk-alert.kql.tftpl). Splunk does not have to change.

An alert whose result quotes one of these incidents by name raises no incident. It stays in the table.
Without that, Splunk could read an incident back, raise an alert on it, and start a loop.

### Limits

- Up to 30 alerts a minute get an incident each. Past that, the first 29 do and the 30th covers the rest.
- The Logic App tries to write an alert for about an hour and a half before it gives up. Then
  `Splunk alert not written` fires, and resubmitting the run in its run history sends the alert again.
- Splunk sends an alert once. If it cannot reach the Logic App at all, nothing in Azure knows about it:
  look for `sendmodalert` errors in Splunk's `_internal` index.

## Events

Splunk writes a copy of the events to a folder on its own server, one line of JSON each. A sender on the
same server reads the folder and posts the lines to Azure over HTTPS. Nothing new listens on the
network. Splunk and both senders come for Windows as well as Linux, though only Linux is tested here.
Splunk Cloud Platform cannot write files, so there it takes a heavy forwarder of your own.

**1. Make the folder** where events are parsed, which is a heavy forwarder, or an indexer if there is
none. Splunk's user writes to it and nobody else needs more than to read it. Splunk never deletes these
files, so something else has to. On Linux, a line in `/etc/tmpfiles.d/siembiosis.conf` does both:

```text
d /var/siembiosis/events 0750 splunk splunk 3d
```

**2. Install the app** in [splunk-server/siembiosis_events](splunk-server/siembiosis_events/default). It is
three short files: the folder, a ruleset that sends it a copy of an event, and the sourcetypes that take
the ruleset. List yours in its [props.conf](splunk-server/siembiosis_events/default/props.conf), then install
it as you would any other app, and restart Splunk. The events are still indexed in Splunk as before.

- It needs Splunk Enterprise 9.3 or later.
- Put it on the heavy forwarders or on the indexers, not on both. A ruleset runs on each, and every event
  would be sent twice.
- Remove the app whole. While a ruleset names a destination that is not there, Splunk stops taking in
  anything at all.

**3. Pick a sender.**

| | Azure Monitor Agent | Vector |
| --- | --- | --- |
| Signs in as | The server itself | An app registration, with a certificate or a client secret |
| The server needs | [Azure Arc](https://learn.microsoft.com/en-us/azure/azure-arc/servers/overview), unless it is in Azure, and [the agent](https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-manage) | [Vector](https://vector.dev/docs/setup/installation/) |
| You set | `splunk_server_ids` | `vector_identity` |

For the agent, give the stack the server's resource id. The agent fetches the rule by itself.

```sh
export TF_VAR_splunk_server_ids='{"hf01": "<resource id>"}'
just apply to-sentinel
```

For Vector, give it an app registration. The `splunk_identity` output of `03-to-splunk` is the one Splunk
already has a certificate for.

```sh
export TF_VAR_vector_identity='{"client_id": "<id>", "object_id": "<id>"}'
just apply to-sentinel
terraform -chdir=stacks/04-to-sentinel output -json vector_settings > siembiosis.json
```

Copy that file and [splunk-server/vector.yaml](splunk-server/vector.yaml) to `/etc/vector`, with the
certificate and its private key as `siembiosis.pfx`, which only Vector's user can read.

### What the table holds

| Column | Comes from |
| --- | --- |
| `TimeGenerated` | The event's time, as Splunk read it |
| `SourceType`, `Source`, `HostName` | Splunk's `sourcetype`, `source` and `host` |
| `SplunkIndex` | Splunk's `index`, which it writes only when a ruleset sets one |
| `Event` | The event as Splunk has it, whole |
| `Computer` | The server that sent it |

To filter events out or to split one into columns, change [splunk-event.kql](queries/splunk-event.kql).

### Limits

- Splunk files an event under its own date, and Azure Monitor Agent takes no wildcard for a year or a
  month. So the rule lists every month for five years, starting in January of `splunk_events_first_year`. The
  agent passes over an event dated outside them.
- Never send a sourcetype that came from Microsoft. It would go round for ever, and both sides charge for it.

## Settings

| Variable | Default | Use |
| --- | --- | --- |
| `splunk_ip_addresses` | none | The addresses that may call the webhook. |
| `default_severity` | `Medium` | The severity of an incident whose alert does not give one. |
| `splunk_server_ids` | none | The servers whose Azure Monitor Agent reads the events folder. |
| `vector_identity` | none | The app registration Vector signs in as. |
| `splunk_events_folder` | `/var/siembiosis/events` | The folder, as a full path. A Windows path works too. |
| `splunk_events_first_year` | `2026` | The first of the five years of folders the agent reads. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The names and the region. Keep them the same as in `01-platform`. |

[The design](../../docs/design.md#splunk-to-sentinel) says how each route works, and what is still to
prove.
