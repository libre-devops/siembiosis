# 01-platform

This stack deploys the resources that both directions share: the Microsoft Sentinel workspace, the custom tables that
receive Splunk's alerts and events, and the data collection endpoint and rule that ingest the alerts.
Apply this stack first.

## What it deploys

| Resource | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-001` | `libre-devops/rg/azurerm` | Contains every resource below. |
| Workspace `log-<short>-<loc>-<env>-001` | `libre-devops/log-analytics-workspace/azurerm` | 90 days of retention, no daily cap unless you set one, and workspace keys disabled. |
| Microsoft Sentinel | `libre-devops/sentinel/azurerm` | Onboards the workspace. |
| Tables `SplunkAlerts_CL` and `SplunkEvents_CL` | `libre-devops/log-analytics-workspace/azurerm` | One row for each Splunk alert, and one for each raw event. |
| Data collection endpoint `dce-<short>-<loc>-<env>-001` and data collection rule `dcr-<short>-<loc>-<env>-001` | `libre-devops/data-collection/azurerm` | Accept an alert in the form Splunk sends it and transform it into the table's columns. |
| Diagnostic settings | `libre-devops/diagnostic-settings/azurerm` | Send the workspace's logs, the rule's errors and Sentinel's health log to the workspace. |

## How it works

The data collection rule accepts Splunk's webhook payload under Splunk's own field names and renames
each field as the row is ingested:

| Received as | Stored as | Set by |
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
the KQL are all generated from that list, so neither Splunk nor the Logic App has to change.

The data collection rule for `SplunkEvents_CL` is deployed by
[04-to-sentinel](../04-to-sentinel/README.md#events), because it names the folder it reads on the Splunk
server.

To write a row, a caller needs a Microsoft Entra ID token and the Monitoring Metrics Publisher role on
the rule. The `logs_ingestion_uri` output is the address to post to.

## Settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | Resource naming and the Azure region. |
| `workspace_daily_quota_gb` | none | A daily ingestion cap, in GB. When it is reached, ingestion stops for the rest of the day, security data included, so use it only in test estates. |
| `workspace_retention_days` | `90` | Microsoft Sentinel includes 90 days at no extra charge. |
| `owner`, `cost_centre`, `deployed_repo`, `deployed_branch` | see [variables.tf](variables.tf) | Tags. |

## Limitations

To rebuild soon after a destroy, use another Terraform workspace or another `short`. For well over an
hour after a Sentinel workspace is deleted, Sentinel can continue to resolve its name to the deleted
workspace.
