# 05-observability

What says so when a route stops. Nothing breaks loudly when Splunk stops reading, or a sender stops
sending: the data is simply not there, and somebody notices a week later. This stack emails you instead.
Apply it last: it watches what the other stacks built.

> [!NOTE]
> The alerts have been planned and tested with mocked providers. None has fired in Azure yet:
> [Still to prove](../../docs/design.md#still-to-prove) keeps the list.

## What it deploys

| What | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-005` | `libre-devops/rg/azurerm` | Holds everything below. |
| Action group `ag-<short>-<loc>-<env>-005` | `libre-devops/monitor-action-group/azapi` | Emails `alert_email_addresses`. Every alert goes to it. |
| Seven log search alert rules | `libre-devops/monitor-alerts/azurerm` | Each reads the Sentinel workspace. The one for the certificates is made only when one is kept. |
| One activity log alert | `libre-devops/monitor-alerts/azurerm` | For the workspace itself, which the other seven cannot speak for. |
| `Log Analytics Reader` on the workspace | `libre-devops/role-assignment/azurerm` | For each rule's own identity, which its query runs as. |
| A diagnostic setting on the Event Hubs namespace | `libre-devops/diagnostic-settings/azurerm` | Sends the namespace's metrics to the workspace. Only with an alert about the hubs. |

It finds the workspace and the namespace by name, as the other stacks find each other.

## Use it

**1. Say who is told.**

```sh
./ldo-siem set alert_email_addresses '["soc@example.com"]'
./ldo-siem apply observability
```

With no address the alerts still fire, and show only in the Azure portal under Monitor, Alerts.

The certificates it watches are the ones `./ldo-siem certificate rotate` kept for
[03-to-splunk](../03-to-splunk/README.md#a-new-certificate): the same settings serve both stacks. This
stack reads the day each expires and nothing else.

**2. Send Microsoft Entra ID's sign-in logs to the workspace**, if they do not go there yet. The two
alerts about signing in read `AADServicePrincipalSignInLogs`, and stay quiet without it. It is a setting
of the tenant, so it is not in Terraform: in the Entra admin centre, under Monitoring and health,
[add a diagnostic setting](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings)
that sends `ServicePrincipalSignInLogs` to the workspace. Sentinel's Microsoft Entra ID connector does
the same thing.

**3. When a certificate is close to its last day**, [change it](../03-to-splunk/README.md#a-new-certificate).
`./ldo-siem certificate rotate` and `./ldo-siem certificate retire` apply this stack as well, so the alert
follows.

**4. Ask for yourself, at any time.** `./ldo-siem status` asks Azure what these alerts ask, there and
then, and says what it found for each route. It needs none of this stack, uses the limits kept for it,
and ends with 1 when something needs a look.

Where only one direction is taken, `./ldo-siem set direction pull` or `push` says so, and the alerts
about the other are kept and do not run. With `push` the stack looks for no namespace either. See
[Push, pull and sync](../../docs/design.md#push-pull-and-sync).

## Alerts

Each alert fires when its query returns a row, and each has a variable to switch it off. A rule that is
switched off is kept, disabled.

| Alert | Severity | Fires when | What to do |
| --- | --- | --- | --- |
| Splunk has stopped reading the event hubs | 1 | Events reached the hubs more than an hour ago, and nothing has read any for `hubs_quiet_hours`. | Ask the Splunk team whether Splunk is up and the add-on's inputs are on. Look for "Splunk could not sign in to Microsoft" beside it. A hub keeps what is unread for `event_hub_retention_days`, 7 by default, so that is how long there is. |
| Nothing is reaching the event hubs | 2 | Events reached the hubs within the last two days, and none has for `hubs_quiet_hours`. | `./ldo-siem stream show` lists Defender's streams: somebody may have removed this one. For Sentinel's tables, look at the data export rule on the workspace. |
| A Splunk server has stopped sending events | 1 | A server that sent events within the last two days has sent none for `events_quiet_hours`. Each server has an alert of its own. | On that server, see whether Azure Monitor Agent or Vector is running and can reach Azure, and whether Splunk still writes to the events folder. The files wait there, so nothing is lost until they are cleared out. |
| Splunk has stopped signing in to Microsoft | 1 | Splunk's app registration signed in to a service within the last two days, and has not for `sign_in_quiet_hours`. Each service has an alert of its own. | The service named says which route: Microsoft Graph carries incidents, Event Hubs carries Defender's events and Sentinel's tables, and Azure Monitor carries what Vector sends. Ask the Splunk team about that input. |
| Splunk could not sign in to Microsoft | 1 | Microsoft Entra ID refused a sign-in by Splunk's app registration. | Run `sign-in-failed.kql` for the error code and what it said. The usual cause is the certificate: expired, or not the one `03-to-splunk` holds. |
| Azure refused what Splunk sent | 2 | A data collection rule could not write an alert or an event. Each rule has an alert of its own. | Run `rows-refused.kql` for the rule, the stream and the message. The row was dropped, so it has to be sent again once the cause is put right. |
| Splunk's certificate is about to expire | 2 | A certificate the app registration holds has `certificate_expiry_warning_days` or fewer left, or has expired. Each certificate has an alert of its own, named by its thumbprint. | [Change it](../03-to-splunk/README.md#a-new-certificate): `./ldo-siem certificate rotate` adds a new one, and `./ldo-siem certificate retire` drops this one once Splunk has changed over. It emails once a day until then. |
| The Sentinel workspace is down | | Azure Resource Health reports the workspace unavailable or degraded, through Azure's doing. | Open the workspace's Resource health page. Nothing reaches Sentinel meanwhile, and the other alerts cannot run. |

Every alert but the certificates' resolves itself once its query returns nothing, so a lasting fault
raises one alert and not one for each run.

An alert about something that has stopped reads back two days, which is as far as Azure lets a rule
read. What has been silent for longer than that drops out, and its alert resolves. What never started is
never listed, so a route you do not use raises nothing.

Each rule runs its query as its own managed identity. The first runs after the first apply can fail
until its role on the workspace takes effect.

## Queries

The alerts' queries are in [queries](queries). Each runs as it stands in Log Analytics, with the defaults
its own `let` lines give, and the stack sets those lines from its variables.

| Query | Reads |
| --- | --- |
| [hubs-unread.kql](queries/hubs-unread.kql), [hubs-empty.kql](queries/hubs-empty.kql) | `AzureMetrics`, for the namespace's messages in and out |
| [events-stopped.kql](queries/events-stopped.kql) | `SplunkEvents_CL`, by when each row arrived |
| [sign-in-stopped.kql](queries/sign-in-stopped.kql), [sign-in-failed.kql](queries/sign-in-failed.kql) | `AADServicePrincipalSignInLogs` |
| [rows-refused.kql](queries/rows-refused.kql) | `DCRLogErrors`, for the two rules Splunk's data goes through |
| [certificate-expiry.kql](queries/certificate-expiry.kql) | No table: the days come from the certificates |

## Limits

- **The hubs are watched as one.** Azure sends a namespace's metrics to a workspace as one figure for all
  its hubs. With `sentinel_tables` set there are two hubs, and an alert about them fires only when both
  are unread, or both are empty. The alerts about signing in cannot tell the hubs apart either.
  `./ldo-siem status` can: it asks Azure Monitor for each hub's own figures.
- **The incidents route has one witness.** Splunk reads incidents from Microsoft Graph, and only the
  sign-in logs show whether it still does. Without them in the workspace, nothing here watches that route.
- **A webhook Splunk could not post is not seen.** When Splunk cannot reach the Logic App, nothing in
  Azure knows there was an alert. Splunk's own `_internal` index records it. An alert that arrived and
  could not be written does raise an incident, from the rule in
  [04-to-sentinel](../04-to-sentinel/README.md).
- **A quiet sourcetype looks like a stopped server.** Set `events_quiet_hours` above the longest gap your
  events normally have.

## Settings

| Variable | Default | Use |
| --- | --- | --- |
| `alert_email_addresses` | none | Who is emailed. Keep it with `./ldo-siem set`, never in the repository. |
| `splunk_certificate`, `splunk_second_certificate` | none | The public certificates, as PEM text. `./ldo-siem certificate rotate` keeps them. With neither, no certificate is watched. |
| `certificate_expiry_warning_days` | `30` | How long before a certificate expires its alert starts. |
| `hubs_quiet_hours` | `6` | How long the hubs may go unread, or receive nothing. |
| `events_quiet_hours` | `6` | How long a server may send no events. |
| `sign_in_quiet_hours` | `30` | How long Splunk may go without signing in to a service. A token can last about a day, so less than that raises false alarms. |
| `alert_evaluation_frequency` | `PT15M` | How often each rule runs. This sets the price (below). |
| `direction` | `both` | `pull` runs the alerts about the hubs, Splunk's sign-in and its certificate alone. `push` runs those about events and rows alone. The workspace is watched either way. |
| `alert_hubs_unread_enabled`, `alert_hubs_empty_enabled` | `true` | Switch these alerts off. With both off, the stack looks for no namespace. |
| `alert_events_stopped_enabled`, `alert_rows_refused_enabled` | `true` | Switch these alerts off. |
| `alert_sign_in_stopped_enabled`, `alert_sign_in_failed_enabled` | `true` | Switch these alerts off. |
| `alert_certificate_expiry_enabled`, `alert_workspace_down_enabled` | `true` | Switch these alerts off. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The names and the region. Keep them the same in every stack: that is how the stacks find each other. |

## Cost

A log search alert rule is billed by the month, at a price set by how often it runs. These are from the
Azure retail price list for Azure Monitor alerts in UK South, read on 30 December 2026 (meter "Alerts
System Log Monitored at N Minute Frequency"):

| Frequency | Each rule, a month |
| --- | --- |
| 15 minutes (the default) | about £0.38 |
| 10 minutes | about £0.76 |
| 5 minutes | about £1.14 |

All seven rules at the default cost about £2.67 a month. The list has no price for a rule slower than 15
minutes, so the certificate's rule, which runs once a day, is counted at that one. A rule that keeps an
alert for each server or each service has a further meter, "Alerts Resource Monitored at 15 Minute
Frequency", at about £0.04 a month. The activity log alert has no charge. The namespace's metrics are
billed as data in the workspace, and the emails as notifications.

[The design](../../docs/design.md#watching-the-routes) says why each alert reads what it does.
