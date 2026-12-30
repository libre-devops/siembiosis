# 04-to-sentinel

Everything that goes from Splunk to Microsoft Sentinel: the alerts the Splunk team picks, and the raw
events they pick. Take either or both. Apply [01-platform](../01-platform/README.md) first: it holds the
tables they land in. With `sync_back`, a change somebody makes to an incident in Splunk goes this way too.

## What it deploys

| What | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-004` | `libre-devops/rg/azurerm` | Holds everything below. |
| Logic App `logic-<short>-<loc>-<env>-004` | `libre-devops/logic-app-workflow/azapi` | Takes Splunk's webhook and writes the alert to `SplunkAlerts_CL`. Its runs are logged to the workspace. |
| `Monitoring Metrics Publisher` on the alerts' rule | `libre-devops/role-assignment/azurerm` | For the Logic App's managed identity, which can write alerts and do nothing else. |
| Analytics rule `Splunk alert` | `libre-devops/sentinel-alert-rule/azurerm` | Runs every minute. Each of Splunk's alerts becomes a Sentinel alert with an incident. |
| Analytics rule `Splunk alert not written` | `libre-devops/sentinel-alert-rule/azurerm` | Raises an incident when the Logic App could not write an alert. |
| Data collection rule `dcr-<short>-<loc>-<env>-004` | `libre-devops/data-collection/azurerm` | Says which files Azure Monitor Agent reads on a Splunk server, and shapes each line into `SplunkEvents_CL`. |
| A diagnostic setting on the events' rule | `libre-devops/diagnostic-settings/azurerm` | Sends the rule's errors to the workspace, where [05-observability](../05-observability/README.md) looks for a row it refused. |
| `Monitoring Metrics Publisher` on the events' rule | `libre-devops/role-assignment/azurerm` | Only with `vector_identity`. |
| Logic App `logic-<short>-<loc>-<env>-incidents-004` | `libre-devops/logic-app-workflow/azapi` | Only with `sync_back`. Takes a change from Splunk's webhook and makes it to the incident in Sentinel. |
| A role that reads and changes incidents, given at the workspace | `libre-devops/role-assignment/azurerm` | Only with `sync_back`. For that Logic App's managed identity, which can do nothing else. |
| Analytics rule `Splunk incident change not made` | `libre-devops/sentinel-alert-rule/azurerm` | Only with `sync_back`. Raises an incident when that Logic App's run failed. |

## Alerts

**1. Say where Splunk calls from.** Nobody can call the webhook until you do. Use the public addresses
of the search heads.

```sh
./ldo-siem set splunk_ip_addresses '["203.0.113.10"]'
./ldo-siem apply to-sentinel
```

For the server `02-splunk` builds, set `test_server_enabled` instead. The stack finds that server's
address by name and lets it call, so there is no address to copy.

```sh
./ldo-siem set test_server_enabled true
./ldo-siem apply to-sentinel
```

**2. Try it without Splunk**, from an address you listed. The command posts an alert as Splunk would,
marked so that nothing older is mistaken for it, and waits for the row in `SplunkAlerts_CL` and then for
the incident. The incident is real, of Informational severity: close it when you have seen it.

```sh
./ldo-siem prove alerts
```

`--from test-server` has the server `02-splunk` builds post it, when your own address is not one the
webhook lets call. `--from hand` prints the post for the Splunk team to run, and waits.

**3. Give the Splunk team the address and the `splunk_settings` output.** `./ldo-siem webhook show` prints
the address. It is signed, so hand it over as you would a password. On each alert they choose, they:

- add the **Webhook** action with that address
- set it to trigger **For each result**, because the webhook only ever sends the first one.

They also turn on Splunk's allow list with this address in it, so no alert can call any other. It goes
in `etc/apps/alert_webhook/local/alert_actions.conf`:

```ini
[webhook]
enable_allowlist = true
allowlist.sentinel = <webhook_allow_list>
```

[Splunk's manual](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.4/manage-alert-and-alert-action-permissions/configure-webhook-allow-list)
puts it in `etc/system/local`. There Splunk 10.4.6 ignored it and called any address at all, because the
webhook app's own default comes first.

If the address leaks, make a new one and hand that over. The old one stops working at once, so every
alert in Splunk that posts to it needs the new one. The allow list does not change.

```sh
./ldo-siem webhook rotate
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

An alert about something Splunk read from Defender raises no incident: it is in Defender already, and
raising it again would start a loop. The rule knows one by its `incidentWebUrl`, or by a `displayName` or
`title` that starts with `Splunk: `. The alert stays in the table. If you do want an incident for one, leave
those fields out of the Splunk search's result.

### Limits

- Up to 30 alerts a minute stand alone. Past that, 29 do and the 30th lists them all: 40 results at once came
  as 29 alerts of one result and one of 40.
- Where the workspace is connected to the Defender portal,
  [Defender decides](https://learn.microsoft.com/en-us/azure/sentinel/move-to-defender) which alerts make
  one incident. Three users failing to sign in to one host came as three alerts in one incident. Alerts
  from two searches about one host were joined as well, and the incident lost its name: it became
  "Suspicious activity incident".
- A new workspace is not always connected. The first one built here was, and a second in the same tenant
  was not. `ProviderName` in `SecurityIncident` says who made an incident: `Microsoft XDR` where the
  workspace is connected, and `Azure Sentinel` where it is not.
- While Azure is busy or out of reach, the Logic App tries to write an alert for about an hour and a half.
  When Azure refuses it, the run fails at once. Either way `Splunk alert not written` fires within about
  20 minutes, and resubmitting the run in its run history sends the alert again. If the Logic App had lost
  its role, give it back and wait ten minutes first.
- Splunk sends an alert once. If it cannot reach the Logic App at all, nothing in Azure knows about it:
  look for `sendmodalert` errors in Splunk's `_internal` index.

## Events

Splunk writes a copy of the events to a folder on its own server, one line of JSON each. A sender on the
same server reads the folder and posts the lines to Azure over HTTPS. Nothing new listens on the
network. Splunk and both senders come for Windows as well as Linux, though only Linux is tested here.
Splunk Cloud Platform cannot write files, so there it takes a heavy forwarder of your own.

**1. Make the folders** where events are parsed, which is a heavy forwarder, or an indexer if there is
none. They belong to Splunk's user. Splunk never deletes what it writes, so something else has to: on
Linux, two lines in `/etc/tmpfiles.d/siembiosis.conf` clear files out after three days.

```text
d /var/siembiosis/events 0750 splunk splunk 3d
X /var/siembiosis/events/year=*/month=*
```

```sh
sudo systemd-tmpfiles --create /etc/tmpfiles.d/siembiosis.conf
sudo -u splunk mkdir -p /var/siembiosis/events/year={2026..2035}/month={01..12}
```

Azure Monitor Agent looks for every month once a second, and logs two errors for each folder it does not
find. Without the last command, that log grows by more than a gigabyte a day. The `X` line keeps the
clean-up from taking the empty folders away.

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

For the agent, give the stack the server's resource id. The agent fetches the rule by itself, and starts
with the events written after that.

```sh
./ldo-siem set splunk_server_ids '{"hf01": "<resource id>"}'
./ldo-siem apply to-sentinel
```

For Vector, say which app registration it signs in as. `{}` is the one `03-to-splunk` made, which Splunk
already has a certificate for. The stack finds it by name, so there are no ids to copy.

```sh
./ldo-siem set vector_identity '{}'
./ldo-siem apply to-sentinel
terraform -chdir=stacks/04-to-sentinel output -json vector_settings > siembiosis.json
```

For an app registration of your own, give its ids: `'{"client_id": "<id>", "object_id": "<id>"}'`. To find
`03-to-splunk`'s, whoever runs Terraform has to be able to read app registrations in Microsoft Entra ID. A
member of the tenant can, and a pipeline's identity needs `Application.Read.All`.

Copy that file and [splunk-server/vector.yaml](splunk-server/vector.yaml) to `/etc/vector`, with the
certificate and its private key as `siembiosis.pfx`, which only Vector's user can read.

```sh
openssl pkcs12 -export -in <certificate and key>.pem -out siembiosis.pfx -passout pass:
```

To use a client secret instead, change the two settings `vector.yaml` points out.

Splunk lets no other user read the files it writes. The agent runs as root, so it can. Vector needs this
in `/etc/systemd/system/vector.service.d/siembiosis.conf`, then `systemctl daemon-reload` and a restart:

```ini
[Service]
AmbientCapabilities=CAP_DAC_READ_SEARCH
```

Vector starts with everything in the folder, so do not put it on a server whose agent has sent the same
files.

**4. See one event arrive.** The command prints a line to write in the events folder, marked so that
nothing older is mistaken for it, and waits for it in `SplunkEvents_CL`. With `--from test-server` it
writes the line on the server `02-splunk` builds itself.

```sh
./ldo-siem prove events
```

### What the table holds

| Column | Comes from |
| --- | --- |
| `EventTime` | The event's time, as Splunk read it |
| `TimeGenerated` | The same, unless the event is over two days old. Azure takes no time that old, so it is then the time it arrived |
| `SourceType`, `Source`, `HostName` | Splunk's `sourcetype`, `source` and `host` |
| `SplunkIndex` | Splunk's `index`. Empty when the input names none, which is Splunk's default index |
| `Event` | The event as Splunk has it, whole |
| `Computer` | The server that sent it |

To filter events out or to split one into columns, change [splunk-event.kql](queries/splunk-event.kql).

### Limits

- Splunk files an event under its own date, and a rule for Azure Monitor Agent takes no wildcard for a
  year or a month. So the rule lists every month from 2026 to 2035, which is as many as Azure allows. The
  agent passes over an event dated outside them.
- Never send a sourcetype that came from Microsoft. It would go round for ever, and both sides charge for it.

## Changes to incidents

Microsoft Sentinel leads and Splunk follows, and nothing here can change an incident. `sync_back` is the
option for both ways: a change somebody asks for in Splunk is made in Sentinel.
[Sync](../../docs/design.md#sync) says how the whole of it works.

```sh
./ldo-siem set sync_back true
./ldo-siem apply to-sentinel
```

It takes `direction` at `both`, and `SecurityIncident` among `sentinel_tables`, since Splunk has to know
an incident before it can ask for a change to it. Whoever applies the stack has to be an Owner of the
resource group `01-platform` built: the Logic App's role is made here, and Azure lets only an Owner make
a role.

**1. Give the Splunk team the second address.** It is signed, like the first, and takes calls from the
same addresses.

```sh
./ldo-siem webhook show --for incidents
```

**2. They switch the search on.** In the app
[siembiosis_incidents](../03-to-splunk/README.md#incidents-kept-in-step), the search
**SIEMbiosis: send changes to Microsoft Sentinel** has a Webhook action with no address, and no schedule.
They give the action the address and switch the schedule on. Where Splunk keeps an allow list for
webhooks, as Splunk Cloud does, the pattern for this one is `incidents_webhook_allow_list` in the output
`splunk_settings`.

With the test server `ldo-siem` does both, whenever this stack is applied, and switches the search off
again when `sync_back` is taken away or the stack is destroyed.

**3. Prove it.** With the test server, `./ldo-siem prove sync` asks Splunk for a change and finds it in
Sentinel, then makes two changes at once and shows that Sentinel's stands.

### What the Logic App does

| What Splunk sends | What happens | How the run ends |
| --- | --- | --- |
| A change, and Sentinel still says what Splunk saw when it was asked for | The incident is written back as it was read, with the status, closing reason, severity and owner Splunk wants | Succeeded |
| The same change again | Nothing. Sentinel says it already | Succeeded |
| A change, and somebody has changed one of the four in Sentinel since | Nothing. Sentinel's own change stands | Cancelled |
| A change to an incident that is not in this workspace | Nothing. The incident is not found | Failed |
| Something that is not a change: a status Sentinel does not have, or an id that is not 36 characters | Nothing. Splunk gets a 400 | No run |

- An incident that Splunk closes takes the comment "Closed in Splunk by" and whoever asked. One it
  reopens loses its closing reason, as Sentinel asks.
- An owner is a sign-in name, which Sentinel looks up. A name Sentinel does not know is kept as it was
  given, and shows as an unknown user: Sentinel does not refuse it.
- Everything else about the incident is written back as it was read: its title, description, labels and
  times.

### Limits

- The Logic App reads the incident and then writes it. Where Sentinel changed it between the two,
  Sentinel refuses the write, the run fails, and `Splunk incident change not made` fires within about
  20 minutes. Splunk sends the change again twenty minutes after the first time, and it is then held
  against what Sentinel says by then.
- Splunk's webhook does not wait for an answer, so Splunk never sees a run fail. It learns that a change
  was made from what Sentinel sends back, and gives up on one that has not shown after three tries.
- A Logic App's runs take a while to start reaching the workspace after it is first built. Here the
  runs of the first quarter of an hour never arrived, and one made 39 minutes after the apply did. A
  run that fails in that time raises nothing, and `ldo-siem status` still counts it.
- One Splunk sends its changes to one workspace: the search has one address.
- Comments are not sent, and neither is anything else about an incident.

## Settings

| Variable | Default | Use |
| --- | --- | --- |
| `splunk_ip_addresses` | none | The addresses that may call the webhook. |
| `test_server_enabled` | `false` | `true` when `02-splunk` is applied here. Its server's address may call the webhook too. |
| `sync_back` | `false` | `true` to make in Sentinel a change somebody asks for in Splunk. See [Changes to incidents](#changes-to-incidents). |
| `default_severity` | `Medium` | The severity of an incident whose alert does not give one. |
| `splunk_server_ids` | none | The servers whose Azure Monitor Agent reads the events folder. |
| `vector_identity` | none | The app registration Vector signs in as. `{}` is the one `03-to-splunk` made. |
| `splunk_events_folder` | `/var/siembiosis/events` | The folder, as a full path. A Windows path works too. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The names and the region. Keep them the same in every stack: that is how the stacks find each other. |

[The design](../../docs/design.md#splunk-to-sentinel) says how each route works, and what is still to
prove.
