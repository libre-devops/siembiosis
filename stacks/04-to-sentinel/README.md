# 04-to-sentinel

This stack deploys the routes from Splunk to Microsoft Sentinel: the alerts the Splunk team selects, and
the raw events they select. Either route can be used without the other. With `sync_back`, the stack also
deploys two-way incident synchronisation, which applies a change requested in Splunk to the incident in
Microsoft Sentinel.

## What it deploys

| What | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-004` | `libre-devops/rg/azurerm` | Contains every resource below. |
| Logic App `logic-<short>-<loc>-<env>-004` | `libre-devops/logic-app-workflow/azapi` | Receives Splunk's webhook and writes the alert to `SplunkAlerts_CL`. Its runs are logged to the workspace. |
| `Monitoring Metrics Publisher` on the data collection rule for alerts | `libre-devops/role-assignment/azurerm` | Granted to the Logic App's managed identity, which can write alerts and has no other access. |
| Analytics rule `Splunk alert` | `libre-devops/sentinel-alert-rule/azurerm` | A near-real-time rule that runs every minute. Each Splunk alert becomes a Microsoft Sentinel alert with an incident. |
| Analytics rule `Splunk alert not written` | `libre-devops/sentinel-alert-rule/azurerm` | Raises an incident when the Logic App could not write an alert. |
| Data collection rule `dcr-<short>-<loc>-<env>-004` | `libre-devops/data-collection/azurerm` | Defines the files Azure Monitor Agent reads on a Splunk server, and transforms each line into a row of `SplunkEvents_CL`. |
| A diagnostic setting on the data collection rule for events | `libre-devops/diagnostic-settings/azurerm` | Sends the rule's errors to the workspace, where [05-observability](../05-observability/README.md) detects a row the rule rejected. |
| `Monitoring Metrics Publisher` on the data collection rule for events | `libre-devops/role-assignment/azurerm` | Only with `vector_identity`. |
| Logic App `logic-<short>-<loc>-<env>-incidents-004` | `libre-devops/logic-app-workflow/azapi` | Only with `sync_back`. Receives a change from Splunk's webhook and applies it to the incident in Microsoft Sentinel. |
| A custom role that reads and updates incidents, assigned at the workspace | `libre-devops/role-assignment/azurerm` | Only with `sync_back`. Granted to that Logic App's managed identity, which has no other access. |
| Analytics rule `Splunk incident change not made` | `libre-devops/sentinel-alert-rule/azurerm` | Only with `sync_back`. Raises an incident when a run of that Logic App fails. |

## How it works

- **Alerts.** Splunk's Webhook alert action posts each alert to a Logic App. The Logic App authenticates
  with its managed identity and writes the alert to `SplunkAlerts_CL`, and the analytics rule
  `Splunk alert` raises an incident from it.
- **Events.** Splunk writes a copy of the selected events to a folder on its own server. Azure Monitor
  Agent or Vector, on the same server, reads the folder and sends each line to `SplunkEvents_CL` through
  the stack's data collection rule.
- **Incident changes.** With `sync_back`, a scheduled search in Splunk posts each requested change to a
  second Logic App. That Logic App applies the change to the incident in Microsoft Sentinel, unless the
  incident no longer has the values Splunk held when the change was requested.

Every connection is outbound from Splunk's network. Each webhook address is signed, and each Logic App
accepts calls only from the addresses you list.
[The design](../../docs/design.md#splunk-to-sentinel) describes how each route works.

## Prerequisites

- [01-platform](../01-platform/README.md) is applied first. It deploys the tables that the alerts and
  events are written to.
- For `sync_back`, `direction` is `both`, and `SecurityIncident` is among `sentinel_tables`, because
  Splunk must hold an incident before it can request a change to it.
- For `sync_back`, the identity that applies the stack is an Owner of the resource group that
  `01-platform` deploys. The stack creates the Logic App's custom role in that resource group, which
  requires Owner.

## Alerts

### Deploying alerts

**1. List the addresses Splunk calls from.** The webhook accepts no caller until you do. Use the public
addresses of the search heads.

```sh
./ldo-siem set splunk_ip_addresses '["203.0.113.10"]'
./ldo-siem apply to-sentinel
```

For the test server that `02-splunk` deploys, set `test_server_enabled` instead. The stack looks up that
server's address by name and allows it, so no address is copied by hand.

```sh
./ldo-siem set test_server_enabled true
./ldo-siem apply to-sentinel
```

**2. Test the route without Splunk**, from an address you listed. The command posts an alert in the
format Splunk sends, with a unique marker so that no earlier alert can be mistaken for it. It waits for
the row in `SplunkAlerts_CL` and then for the incident. The incident is real and has Informational
severity: close it once you have confirmed it.

```sh
./ldo-siem prove alerts
```

`--from test-server` posts the alert from the test server, for when your own address is not one the
webhook allows. `--from hand` prints the request for the Splunk team to run, and waits.

**3. Give the Splunk team the webhook address and the `splunk_settings` output.**
`./ldo-siem webhook show` prints the address. The address is signed, so treat it as a password. On each
alert they select, the Splunk team:

- adds the **Webhook** action with that address
- sets the alert to trigger **For each result**, because the webhook action sends only the first result.

The Splunk team also enables Splunk's webhook allow list with this address in it, so that no alert can
post to any other address. The setting belongs in `etc/apps/alert_webhook/local/alert_actions.conf`:

```ini
[webhook]
enable_allowlist = true
allowlist.sentinel = <webhook_allow_list>
```

[Splunk's manual](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.4/manage-alert-and-alert-action-permissions/configure-webhook-allow-list)
places the setting in `etc/system/local`. In that location Splunk 10.4.6 does not apply it and posts to
any address, because the webhook app's own default takes precedence.

### Incident fields

| Field | Source |
| --- | --- |
| Name | `Splunk: ` followed by the name of the Splunk search |
| Severity | `urgency` or `severity` in the result, otherwise `default_severity` |
| Account | `user` in the result |
| Host | `dest`, or `host` |
| IP address | `src_ip`, or `src` when it is an IPv4 address |
| Link | The results in Splunk |

These are the field names of Splunk's Common Information Model. To map other fields, edit
[splunk-alert.kql.tftpl](queries/splunk-alert.kql.tftpl). No change is needed in Splunk.

An alert about data that Splunk read from Microsoft Defender raises no incident. The incident already
exists in Defender, and raising it again would create a loop. The rule identifies such an alert by its
`incidentWebUrl`, or by a `displayName` or `title` that begins with `Splunk: `. The alert is still
written to the table. To raise an incident for such an alert, omit those fields from the result of the
Splunk search.

## Events

Splunk writes a copy of the selected events to a folder on its own server, as one line of JSON for each
event. An agent on the same server reads the folder and posts the lines to Azure over HTTPS. No new
listener is opened on the network. With Splunk Cloud Platform, which cannot write files, the events must
pass through a heavy forwarder of your own.

### Deploying events

**1. Create the folders** on the tier that parses events: a heavy forwarder, or an indexer if there is
none. The folders are owned by Splunk's user. Splunk never deletes the files it writes, so something
else must: on Linux, two lines in `/etc/tmpfiles.d/siembiosis.conf` remove files after three days.

```text
d /var/siembiosis/events 0750 splunk splunk 3d
X /var/siembiosis/events/year=*/month=*
```

```sh
sudo systemd-tmpfiles --create /etc/tmpfiles.d/siembiosis.conf
sudo -u splunk mkdir -p /var/siembiosis/events/year={2026..2035}/month={01..12}
```

Azure Monitor Agent checks for every month's folder once a second, and logs two errors for each folder
it does not find. Without the last command, the agent's log grows by more than a gigabyte a day. The `X`
line stops the clean-up from removing the empty folders.

**2. Install the app** in [splunk-server/siembiosis_events](splunk-server/siembiosis_events/default).
Besides `app.conf`, it consists of three short files: the destination folder, a ruleset that sends a
copy of an event to it, and the sourcetypes the ruleset applies to. List your sourcetypes in its
[props.conf](splunk-server/siembiosis_events/default/props.conf), install the app as you would any
other, and restart Splunk. Events continue to be indexed in Splunk as before.

- The app requires Splunk Enterprise 9.3 or later.
- Install it on the heavy forwarders or on the indexers, not on both. A ruleset runs on each, and every
  event would be sent twice.
- To uninstall, remove the whole app. While a ruleset refers to a destination that does not exist,
  Splunk stops ingesting all data.

**3. Select an agent.**

| | Azure Monitor Agent | Vector |
| --- | --- | --- |
| Authenticates as | The server itself | An app registration, with a certificate or a client secret |
| Required on the server | [Azure Arc](https://learn.microsoft.com/en-us/azure/azure-arc/servers/overview), unless it is in Azure, and [the agent](https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-manage) | [Vector](https://vector.dev/docs/setup/installation/) |
| Setting | `splunk_server_ids` | `vector_identity` |

For Azure Monitor Agent, give the stack the server's resource id. The agent retrieves the rule itself,
and sends the events written from then on.

```sh
./ldo-siem set splunk_server_ids '{"hf01": "<resource id>"}'
./ldo-siem apply to-sentinel
```

For Vector, name the app registration it authenticates as. `{}` selects the one `03-to-splunk` deploys,
for which Splunk already holds a certificate. The stack looks it up by name, so no ids are copied by
hand.

```sh
./ldo-siem set vector_identity '{}'
./ldo-siem apply to-sentinel
terraform -chdir=stacks/04-to-sentinel output -json vector_settings > siembiosis.json
```

For an app registration of your own, give its ids: `'{"client_id": "<id>", "object_id": "<id>"}'`. To
look up the one `03-to-splunk` deploys, the identity that runs Terraform must be able to read app
registrations in Microsoft Entra ID. A member of the tenant can, and a pipeline's identity needs
`Application.Read.All`.

Copy that file and [splunk-server/vector.yaml](splunk-server/vector.yaml) to `/etc/vector`, together
with the certificate and its private key as `siembiosis.pfx`, readable only by Vector's user.

```sh
openssl pkcs12 -export -in <certificate and key>.pem -out siembiosis.pfx -passout pass:
```

To use a client secret instead, change the two settings that `vector.yaml` identifies.

Splunk writes its files so that no other user can read them. Azure Monitor Agent runs as root, so it
can read them. Vector needs the following in `/etc/systemd/system/vector.service.d/siembiosis.conf`,
followed by `systemctl daemon-reload` and a restart:

```ini
[Service]
AmbientCapabilities=CAP_DAC_READ_SEARCH
```

Vector starts by sending everything already in the folder, so do not install it on a server whose
Azure Monitor Agent has sent the same files.

**4. Confirm that an event arrives.** The command prints a line to write to the events folder, with a
unique marker so that no earlier event can be mistaken for it, and waits for it in `SplunkEvents_CL`.
With `--from test-server`, the command writes the line on the test server itself.

```sh
./ldo-siem prove events
```

### Table columns

| Column | Source |
| --- | --- |
| `EventTime` | The event's time, as Splunk read it |
| `TimeGenerated` | The same, unless the event is more than two days old. Azure does not accept a time that old, so the column then holds the time the event arrived |
| `SourceType`, `Source`, `HostName` | Splunk's `sourcetype`, `source` and `host` |
| `SplunkIndex` | Splunk's `index`. Empty when the input names none, which is Splunk's default index |
| `Event` | The complete event, as Splunk holds it |
| `Computer` | The server that sent it |

To filter events out, or to split an event into columns, edit [splunk-event.kql](queries/splunk-event.kql).

## Incident changes

By default Microsoft Sentinel is the leader and Splunk is the follower, and nothing this stack deploys
can change an incident. `sync_back` enables two-way synchronisation: a change requested in Splunk is
applied to the incident in Microsoft Sentinel.
[Incident synchronisation](../../docs/design.md#incident-synchronisation) in the design describes both
directions.

### Deploying incident changes

Check the [prerequisites](#prerequisites) for `sync_back`, then set it and apply the stack.

```sh
./ldo-siem set sync_back true
./ldo-siem apply to-sentinel
```

**1. Give the Splunk team the second webhook address.** Like the first, it is signed, and it accepts
calls from the same addresses.

```sh
./ldo-siem webhook show --for incidents
```

**2. The Splunk team enables the search.** In the app
[siembiosis_incidents](../03-to-splunk/README.md#incident-synchronisation), the saved search
**SIEMbiosis: send changes to Microsoft Sentinel** has a Webhook action with no address, and no
schedule. The Splunk team gives the action the address and enables the schedule. Where Splunk enforces
an allow list for webhooks, as Splunk Cloud does, the pattern for this address is
`incidents_webhook_allow_list` in the `splunk_settings` output.

With the test server, `ldo-siem` does both each time this stack is applied. It disables the search
again when `sync_back` is removed or the stack is destroyed.

**3. Test it.** With the test server, `./ldo-siem prove sync` requests a change in Splunk and confirms
it in Microsoft Sentinel. It then makes a change on each side at once and confirms that Sentinel's
change is kept.

### How a change is handled

Each change Splunk posts carries the values it requests and the values the incident had in Splunk when
the change was requested. The Logic App handles it in four steps:

1. It validates the request against the trigger's schema, and rejects one that does not match.
2. It reads the incident from Microsoft Sentinel with its managed identity.
3. It compares the incident's status, closing reason, severity and owner with the values Splunk
   requests, and with the values Splunk held.
4. If the incident already has the requested values, it changes nothing. If the incident still has
   the values Splunk held, it writes the incident back with the requested values. Otherwise it changes
   nothing, and the run ends as cancelled.

| Request from Splunk | Result | Run status |
| --- | --- | --- |
| A change, where the incident in Sentinel still has the values Splunk held when the change was requested | The incident is written back as it was read, with the status, closing reason, severity and owner that Splunk requests | Succeeded |
| The same change again | No change. The incident already has the requested values | Succeeded |
| A change, where one of the four has been changed in Sentinel since | No change. Sentinel's own change is kept | Cancelled |
| A change to an incident that is not in this workspace | No change. The incident is not found | Failed |
| A request that is not a valid change: a status Sentinel does not have, or an incident id that is not 36 characters long | No change. Splunk receives HTTP 400 | No run |

- An incident closed from Splunk receives the comment "Closed in Splunk by" followed by the user who
  requested it. An incident reopened from Splunk loses its closing reason, as Sentinel requires.
- An owner is given as a sign-in name, which Sentinel resolves.
- Every other property of the incident is written back as it was read: its title, description, labels
  and times.

### Role

The Logic App's managed identity holds one custom role, named
`SIEMbiosis: change incidents in <workspace> (<four letters>)`. The role has two actions,
`Microsoft.SecurityInsights/incidents/read` and `Microsoft.SecurityInsights/incidents/write`, and no
others. It is defined in the resource group that `01-platform` deploys, and assigned at the workspace.
The built-in Microsoft Sentinel Responder role also reads every table and runs playbooks, which is why
the stack defines its own.

## Settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `splunk_ip_addresses` | none | The addresses allowed to call the webhook. Each is an IPv4 address or a range such as `203.0.113.0/28`. |
| `test_server_enabled` | `false` | `true` when `02-splunk` is applied in this environment. The test server's address is then also allowed to call the webhook. |
| `sync_back` | `false` | `true` to apply in Microsoft Sentinel a change requested in Splunk. See [Incident changes](#incident-changes). |
| `default_severity` | `Medium` | The severity of an incident whose alert does not provide one: `Informational`, `Low`, `Medium` or `High`. |
| `splunk_server_ids` | none | The servers on which Azure Monitor Agent reads the events folder. |
| `vector_identity` | none | The app registration Vector authenticates as. `{}` selects the one `03-to-splunk` deploys. |
| `splunk_events_folder` | `/var/siembiosis/events` | The events folder, as a full path. A Windows path is also accepted. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The naming prefix, the short region code and the region. Keep them the same in every stack, because the stacks look each other up by name. |

## Outputs

| Output | Value |
| --- | --- |
| `logic_app_id` | Resource id of the Logic App that receives Splunk's alerts. |
| `incidents_logic_app_id` | Resource id of the Logic App that applies incident changes. Null without `sync_back`. |
| `events_rule_id` | Resource id of the data collection rule for Splunk's raw events. |
| `resource_group_name` | Name of the resource group this stack deploys to. |
| `splunk_settings` | What the Splunk team needs besides a webhook address: the trigger mode, `webhook_allow_list` and, with `sync_back`, `incidents_webhook_allow_list`. The addresses are signed and are not outputs: `ldo-siem webhook show` prints them. |
| `vector_settings` | The settings file that `splunk-server/vector.yaml` reads. Null without `vector_identity`. It contains no secret. |

## Operations

### Rotating a webhook address

If a webhook address is disclosed, generate a new one and give it to the Splunk team. The previous
address stops working immediately, so every alert in Splunk that posts to it needs the new one. The
allow list does not change.

```sh
./ldo-siem webhook rotate
./ldo-siem webhook rotate --for incidents
```

The second command rotates the address that incident changes are posted to. With the test server and
`sync_back`, it also gives the new address to the search on the test server.

### Responding to a failed run

`Splunk alert not written` and `Splunk incident change not made` each raise an incident when a run of
their Logic App fails. Each rule runs every 15 minutes, looks back two hours, and reports each failed
run once. Open the failed run in the Logic App's run history to find the cause.

- For an alert, resubmit the run from the run history to send the alert again. If the Logic App had
  lost its role, restore the role and wait ten minutes first.
- For an incident change, Splunk sends the change again by itself: three times in all, twenty minutes
  apart. A cancelled run is not reported, because Sentinel's own change was kept.

## Limitations

**Alerts**

- The rule raises up to 30 separate alerts a minute. Above that, 29 are raised separately and the 30th
  contains every result: 40 results at once produce 29 alerts of one result and one alert of 40.
- Where the workspace is connected to the Defender portal,
  [Defender determines](https://learn.microsoft.com/en-us/azure/sentinel/move-to-defender) which alerts
  are grouped into one incident. For example, three users failing to sign in to one host produce three
  alerts in one incident. Alerts from two searches about one host are also grouped, and the incident
  then takes the name "Suspicious activity incident" in place of the search's.
- A new workspace is not always connected to the Defender portal, even within one tenant.
  `ProviderName` in `SecurityIncident` identifies what created an incident: `Microsoft XDR` where the
  workspace is connected, and `Azure Sentinel` where it is not.
- While Azure is busy or unreachable, the Logic App retries the write of an alert for about an hour and
  a half. When Azure rejects the write, the run fails immediately. In both cases
  `Splunk alert not written` raises an incident within about 25 minutes.
- Splunk sends an alert once. If Splunk cannot reach the Logic App at all, nothing in Azure records the
  attempt: search Splunk's `_internal` index for `sendmodalert` errors.

**Events**

- Splunk and both agents are available for Windows as well as Linux. This route is tested on Linux
  only.
- Splunk files each event under the event's own date, and a data collection rule for Azure Monitor
  Agent accepts no wildcard for a year or a month. The rule therefore lists every month from 2026 to
  2035, which is the most Azure allows. The agent does not send an event dated outside that range.
- Never send a sourcetype that originated from Microsoft. The events would loop between the two SIEMs
  indefinitely, and both would charge for them.

**Incident changes**

- Only the status, closing reason, severity and owner of an incident are synchronised. Comments and
  every other property are not sent.
- The Logic App reads the incident and then writes it. If the incident changes in Sentinel between the
  two, Sentinel rejects the write, the run fails, and `Splunk incident change not made` raises an
  incident within about 25 minutes. Splunk sends the change again twenty minutes after the first
  attempt, and it is then compared with the incident's values at that time.
- Splunk's webhook action does not wait for a response, so Splunk never sees a run fail. Splunk learns
  that a change was applied from the incident data Sentinel sends back, and abandons a change that has
  not appeared after three attempts.
- An owner name that Sentinel does not recognise is not rejected. It is stored as given, and shown as
  an unknown user.
- After a Logic App is first deployed, its runs can take about a quarter of an hour to start reaching
  the workspace. A run that fails in that time raises no incident, and `ldo-siem status` still counts
  it.
- One Splunk deployment sends its changes to one workspace, because the search has one address.
- Applying the stack with `sync_back` requires Owner on the platform resource group, because the stack
  creates a custom role there.
