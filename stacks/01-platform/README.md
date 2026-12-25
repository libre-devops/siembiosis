# 01-platform

What both directions share: the Microsoft Sentinel workspace, the tables Splunk's alerts and events land
in, and the endpoint and rule that take in the alerts. Apply it first.

## What it deploys

| What | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-001` | `libre-devops/rg/azurerm` | Holds everything below. |
| Workspace `log-<short>-<loc>-<env>-001` | `libre-devops/log-analytics-workspace/azurerm` | 90 days of retention, no daily cap unless you set one, and workspace keys off. |
| Microsoft Sentinel | `libre-devops/sentinel/azurerm` | Onboards the workspace. |
| Tables `SplunkAlerts_CL` and `SplunkEvents_CL` | `libre-devops/log-analytics-workspace/azurerm` | One row per Splunk alert, and one per raw event. |
| Endpoint `dce-<short>-<loc>-<env>-001` and rule `dcr-<short>-<loc>-<env>-001` | `libre-devops/data-collection/azurerm` | Take an alert as Splunk sends it and shape it into the table. |
| Diagnostics | `libre-devops/diagnostic-settings/azurerm` | The workspace's logs, the rule's errors and Sentinel's health log, all to the workspace. |

## An alert's journey into the table

The rule takes Splunk's webhook payload under Splunk's own names and renames it on the way in:

| Arrives as | Becomes | Added by |
| --- | --- | --- |
| `received` | `TimeGenerated` | The Logic App |
| `search_name` | `SearchName` | Splunk |
| `sid` | `SearchId` | Splunk |
| `app` | `App` | Splunk |
| `owner` | `Owner` | Splunk |
| `results_link` | `ResultsLink` | Splunk |
| `result` | `Result`, with every field Splunk returned | Splunk |
| `run_id` | `RunId` | The Logic App |

To add or rename a column, change `alert_columns` in [locals.tf](locals.tf). The table, the stream and
the KQL are all built from that list. Neither Splunk nor the Logic App has to change.

The rule for `SplunkEvents_CL` is in [04-to-sentinel](../04-to-sentinel/README.md#events), because it names
the folder it reads on the Splunk server.

To write a row, a caller needs a Microsoft Entra ID token and Monitoring Metrics Publisher on the rule.
The `logs_ingestion_uri` output is the address to post to.

## Settings

| Variable | Default | Use |
| --- | --- | --- |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The names and the region. |
| `workspace_daily_quota_gb` | none | A daily cap in GB. Ingestion stops for the day when it is reached, security data included, so keep it for test estates. |
| `workspace_retention_days` | `90` | Sentinel includes 90 days at no extra charge. |
| `owner`, `cost_centre`, `deployed_repo`, `deployed_branch` | see [variables.tf](variables.tf) | Tags. |

To rebuild soon after a destroy, use another workspace or another `short`. For well over an hour after
a Sentinel workspace is deleted, Sentinel can keep resolving its name to the deleted one.
