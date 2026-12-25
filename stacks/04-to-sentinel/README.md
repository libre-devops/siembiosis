# 04-to-sentinel

Everything that goes from Splunk to Microsoft Sentinel. The alerts' half is built. The relay for events
is still to come. Apply [01-platform](../01-platform/README.md) first: it holds the table and the rule
the alerts go through.

## What it deploys

| What | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-004` | `libre-devops/rg/azurerm` | Holds the Logic App. |
| Logic App `logic-<short>-<loc>-<env>-004` | `libre-devops/logic-app-workflow/azapi` | Takes Splunk's webhook and writes the alert to `SplunkAlerts_CL`. Its runs are logged to the workspace. |
| `Monitoring Metrics Publisher` on the data collection rule | `libre-devops/role-assignment/azurerm` | For the Logic App's managed identity, which can write alerts and do nothing else. |
| Analytics rule `Splunk alert` | `libre-devops/sentinel-alert-rule/azurerm` | Runs every minute and raises an incident for each alert. |
| Analytics rule `Splunk alert not written` | `libre-devops/sentinel-alert-rule/azurerm` | Raises an incident when the Logic App could not write an alert. |

## Use it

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

## What the incident says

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

## Limits

- Up to 30 alerts a minute get an incident each. Past that, the first 29 do and the 30th covers the rest.
- The Logic App tries to write an alert for about an hour and a half before it gives up. Then
  `Splunk alert not written` fires, and resubmitting the run in its run history sends the alert again.
- Splunk sends an alert once. If it cannot reach the Logic App at all, nothing in Azure knows about it:
  look for `sendmodalert` errors in Splunk's `_internal` index.

## Settings

| Variable | Default | Use |
| --- | --- | --- |
| `splunk_ip_addresses` | none | The addresses that may call the webhook. |
| `default_severity` | `Medium` | The severity of an incident whose alert does not give one. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The names and the region. Keep them the same as in `01-platform`. |

[The design](../../docs/design.md#splunk-to-sentinel) says how each route works, and what is still to
prove.
