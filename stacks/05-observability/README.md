# 05-observability

This stack deploys the Azure Monitor alerts that detect a route that has stopped carrying data. A
stopped route raises no error: when Splunk stops reading, or an agent stops sending, the data is simply
absent. The alerts detect that condition and email the addresses you list. Apply this stack last,
because it monitors what the other stacks deploy.

## What it deploys

| Resource | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-005` | `libre-devops/rg/azurerm` | Contains every resource below. |
| Action group `ag-<short>-<loc>-<env>-005` | `libre-devops/monitor-action-group/azapi` | Emails `alert_email_addresses`. Every alert notifies it. |
| Seven log search alert rules | `libre-devops/monitor-alerts/azurerm` | Each queries the Sentinel workspace. The certificate rule is created only when a certificate is stored. |
| One activity log alert | `libre-devops/monitor-alerts/azurerm` | Monitors the workspace itself, which the other seven cannot report on. |
| `Log Analytics Reader` on the workspace | `libre-devops/role-assignment/azurerm` | Assigned to each rule's own identity, which runs the rule's query. |
| A diagnostic setting on the Event Hubs namespace | `libre-devops/diagnostic-settings/azurerm` | Sends the namespace's metrics to the workspace. Deployed only when an alert on the hubs is enabled. |

The stack looks up the workspace and the namespace by name, as the other stacks look each other up.

## How it works

Each log search alert rule runs one query against the Sentinel workspace, as its own managed identity,
and fires when the query returns a row.

Every alert except the certificate alert resolves automatically once its query returns nothing, so a
persistent fault raises one alert and not one for each run.

An alert on something that has stopped looks back two days, which is the longest period Azure allows a
rule to query. A source that has been silent for longer than that drops out of the query, and its alert
resolves. A source that never started is never listed, so a route you do not use raises no alert.

Each alert has a setting that disables it. A disabled rule is kept, in the disabled state.

[The design](../../docs/design.md#monitoring) explains why each alert reads the signal it
does.

## Alerts

| Alert | Severity | Detects | Response |
| --- | --- | --- | --- |
| Splunk has stopped reading the event hubs | 1 | Events reached the hubs more than an hour ago, and nothing has read any for `hubs_quiet_hours`. | Ask the Splunk team whether Splunk is running and the add-on's inputs are enabled. Check whether "Splunk could not sign in to Microsoft" has fired as well. A hub retains unread events for `event_hub_retention_days`, 7 by default, so that is the time available. |
| Nothing is reaching the event hubs | 2 | Events reached the hubs within the last two days, and none has for `hubs_quiet_hours`. | `./ldo-siem stream show` lists Defender's streams: this one may have been removed. For Sentinel's tables, check the data export rule on the workspace. |
| A Splunk server has stopped sending events | 1 | A server that sent events within the last two days has sent none for `events_quiet_hours`. Each server has its own alert. | On that server, check that Azure Monitor Agent or Vector is running and can reach Azure, and that Splunk still writes to the events folder. The files remain in the folder, so nothing is lost until they are cleared. |
| Splunk has stopped signing in to Microsoft | 1 | Splunk's app registration signed in to a service within the last two days, and has not for `sign_in_quiet_hours`. Each service has its own alert. | The service named identifies the route: Microsoft Graph carries incidents, Event Hubs carries Defender's events and Sentinel's tables, and Azure Monitor carries what Vector sends. Ask the Splunk team about that input. |
| Splunk could not sign in to Microsoft | 1 | Microsoft Entra ID rejected a sign-in by Splunk's app registration. | Run `sign-in-failed.kql` for the error code and its message. The usual cause is the certificate: it has expired, or it is not one that `03-to-splunk` holds. |
| Azure refused what Splunk sent | 2 | A data collection rule could not write an alert or an event. Each rule has its own alert. | Run `rows-refused.kql` for the rule, the stream and the message. The row was dropped, so it must be sent again once the cause is corrected. |
| Splunk's certificate is about to expire | 2 | A certificate the app registration holds has `certificate_expiry_warning_days` or fewer left, or has expired. Each certificate has its own alert, named by its thumbprint. | [Rotate it](../03-to-splunk/README.md#rotating-the-certificate): `./ldo-siem certificate rotate` adds a new one, and `./ldo-siem certificate retire` removes this one once Splunk has switched over. The alert emails once a day until then. |
| The Sentinel workspace is down | n/a | Azure Resource Health reports the workspace unavailable or degraded, from a cause on Azure's side. | Open the workspace's Resource health page. Nothing reaches Sentinel in the meantime, and the other alerts cannot run. |

## Queries

The alerts' queries are in [queries](queries). Each runs unchanged in Log Analytics, with the defaults
its own `let` lines give, and the stack sets those lines from its settings.

| Query | Reads |
| --- | --- |
| [hubs-unread.kql](queries/hubs-unread.kql), [hubs-empty.kql](queries/hubs-empty.kql) | `AzureMetrics`, for the namespace's incoming and outgoing messages |
| [events-stopped.kql](queries/events-stopped.kql) | `SplunkEvents_CL`, by when each row arrived |
| [sign-in-stopped.kql](queries/sign-in-stopped.kql), [sign-in-failed.kql](queries/sign-in-failed.kql) | `AADServicePrincipalSignInLogs` |
| [rows-refused.kql](queries/rows-refused.kql) | `DCRLogErrors`, for the two rules Splunk's data goes through |
| [certificate-expiry.kql](queries/certificate-expiry.kql) | No table: the days come from the certificates |

## Prerequisites

- The other stacks of the environment, already applied. This stack monitors what they deploy.
- Microsoft Entra ID's service principal sign-in logs in the workspace, for the two sign-in alerts.
  They read `AADServicePrincipalSignInLogs`, and never fire without it. Sending the logs is a tenant
  setting, so Terraform does not manage it: in the Entra admin centre, under Monitoring and health,
  [add a diagnostic setting](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings)
  that sends `ServicePrincipalSignInLogs` to the workspace. Sentinel's Microsoft Entra ID connector has
  the same effect.

## Deployment

Set the recipients, then apply the stack:

```sh
./ldo-siem set alert_email_addresses '["soc@example.com"]'
./ldo-siem apply observability
```

Without an address the alerts still fire, and appear only in the Azure portal under Monitor, Alerts.

The certificates the stack monitors are those that `./ldo-siem certificate rotate` stored for
[03-to-splunk](../03-to-splunk/README.md#rotating-the-certificate): both stacks read the same settings.
This stack reads each certificate's expiry date and nothing else.

When only one direction is deployed, set it with `./ldo-siem set direction pull` or `push`. The alerts
for the other direction are kept and do not run. With `push`, the stack looks up no namespace either.
[The design](../../docs/design.md#connection-model) describes the directions.

## Settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `alert_email_addresses` | none | The addresses that are emailed. Store it with `./ldo-siem set`, never in the repository. |
| `splunk_certificate`, `splunk_second_certificate` | none | The public certificates, as PEM text. `./ldo-siem certificate rotate` stores them. With neither, no certificate is monitored. |
| `certificate_expiry_warning_days` | `30` | How long before a certificate expires its alert starts. |
| `hubs_quiet_hours` | `6` | How long the hubs may go unread, or receive nothing. |
| `events_quiet_hours` | `6` | How long a server may send no events. |
| `sign_in_quiet_hours` | `30` | How long Splunk may go without signing in to a service. A token can last about a day, so a lower value raises false alarms. |
| `alert_evaluation_frequency` | `PT15M` | How often each rule runs. This sets the price: see [Cost](#cost). |
| `direction` | `both` | `pull` runs only the alerts on the hubs, Splunk's sign-ins and its certificate. `push` runs only those on events and rows. The workspace is monitored either way. |
| `alert_hubs_unread_enabled`, `alert_hubs_empty_enabled` | `true` | Set to `false` to disable these alerts. With both disabled, the stack looks up no namespace. |
| `alert_events_stopped_enabled`, `alert_rows_refused_enabled` | `true` | Set to `false` to disable these alerts. |
| `alert_sign_in_stopped_enabled`, `alert_sign_in_failed_enabled` | `true` | Set to `false` to disable these alerts. |
| `alert_certificate_expiry_enabled`, `alert_workspace_down_enabled` | `true` | Set to `false` to disable these alerts. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The name prefix, the region code and the region. Keep them identical in every stack: the stacks look each other up by name. |

## Operations

### Rotating a certificate that is close to expiry

When the certificate alert fires, [rotate the certificate](../03-to-splunk/README.md#rotating-the-certificate).
`./ldo-siem certificate rotate` and `./ldo-siem certificate retire` apply this stack as well, so the
alert follows the certificates in use.

### Checking on demand

`./ldo-siem status` runs the same checks against Azure on demand, and reports what it found for each
route. It does not depend on this stack, uses the thresholds stored for it, and exits with 1 when
something needs attention.

## Cost

A log search alert rule is billed by the month, at a price set by how often it runs. These prices are
from the Azure retail price list for Azure Monitor alerts in UK South, read on 30 December 2026 (meter
"Alerts System Log Monitored at N Minute Frequency"):

| Frequency | Each rule, a month |
| --- | --- |
| 15 minutes (the default) | about £0.38 |
| 10 minutes | about £0.76 |
| 5 minutes | about £1.14 |

All seven rules at the default cost about £2.67 a month. The list has no price for a rule slower than
15 minutes, so the certificate rule, which runs once a day, is counted at that price. A rule that keeps
an alert for each server or each service has a further meter, "Alerts Resource Monitored at 15 Minute
Frequency", at about £0.04 a month. The activity log alert has no charge. The namespace's metrics are
billed as data in the workspace, and the emails as notifications.

## Limitations

- **The hubs are monitored as one.** Azure sends a namespace's metrics to a workspace as one figure for
  all its hubs. With `sentinel_tables` set there are two hubs, and an alert on the hubs fires only when
  both are unread, or both are empty. The sign-in alerts cannot distinguish the hubs either.
  `./ldo-siem status` can: it queries Azure Monitor for each hub's own figures.
- **The incidents route has a single signal.** Splunk reads incidents from Microsoft Graph, and only
  the sign-in logs show whether it still does. Without them in the workspace, nothing in this stack
  monitors that route.
- **A webhook call that Splunk could not make is not detected.** When Splunk cannot reach the Logic
  App, nothing in Azure knows that there was an alert. Splunk's own `_internal` index records it. An
  alert that arrived and could not be written does raise an incident, from the rule in
  [04-to-sentinel](../04-to-sentinel/README.md).
- **A sourcetype with long gaps resembles a stopped server.** Set `events_quiet_hours` above the
  longest gap your events normally have.
- **The first runs can fail.** Each rule runs its query as its own managed identity, and the first runs
  after the first apply can fail until its role on the workspace takes effect.
