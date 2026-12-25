# What Splunk sends to Microsoft Sentinel: the Logic App its alerts are posted to, and the rules that
# turn them into incidents. The table and the data collection rule are 01-platform's. The relay for
# events is still to come.
module "tags" {
  source  = "libre-devops/tags/azurerm"
  version = "~> 4.0"

  cost_centre     = var.cost_centre
  owner           = var.owner
  deployed_branch = var.deployed_branch
  deployed_repo   = var.deployed_repo
  additional_tags = { Application = "siembiosis" }

  # LastUpdated changes on every plan; left on, every apply would update every resource's tags.
  include_timestamp_tags = false
}

module "rg" {
  source  = "libre-devops/rg/azurerm"
  version = "~> 5.0"

  resource_groups = [{ name = local.resource_group_name, location = var.location, tags = merge(module.tags.tags, { "hidden-title" = "siembiosis to Sentinel" }) }]
}

# Splunk's webhook has an address and no sign-in. The address is signed, and only the callers listed
# here may use it; an empty list lets nobody but another Logic App call.
module "logic_app" {
  source  = "libre-devops/logic-app-workflow/azapi"
  version = "~> 4.7"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  # A run that fails is then a row in the workspace, which the second rule below looks for.
  diagnostics = { log_analytics_workspace_id = data.azurerm_log_analytics_workspace.sentinel.id }

  workflows = {
    (local.logic_app_name) = {
      title      = "HTTP - Splunk alerts to ${replace(local.alert_stream, "Custom-", "")}"
      definition = local.definition
      parameters = {
        logs_ingestion_uri = { type = "String", value = local.logs_ingestion_uri }
      }
      access_control = { trigger = { allowed_ips = local.callers } }
    }
  }
}

# The one thing the Logic App may do: write to the one rule.
module "logic_app_writes_alerts" {
  source  = "libre-devops/role-assignment/azurerm"
  version = "~> 5.3"

  role_assignments = {
    alerts = {
      scope          = data.azurerm_monitor_data_collection_rule.alerts.id
      principal_ids  = [module.logic_app.identities[local.logic_app_name].principal_id]
      principal_type = "ServicePrincipal"
      role_names     = ["Monitoring Metrics Publisher"]
    }
  }
}

module "analytics_rules" {
  source  = "libre-devops/sentinel-alert-rule/azurerm"
  version = "~> 5.1"

  workspace_id = data.azurerm_log_analytics_workspace.sentinel.id

  # Near real time: it runs every minute.
  nrt_alert_rules = {
    "Splunk alert" = {
      description    = "Splunk raised an alert. The incident takes the name of the Splunk search, and its severity when the search returns one."
      query          = local.alert_query
      severity       = var.default_severity
      event_grouping = { aggregation_method = "AlertPerResult" }

      alert_details_override = [{
        display_name_format  = "${local.alert_name_prefix}{{SearchName}}"
        description_format   = "The Splunk search {{SearchName}}, in the app {{App}}, raised this alert. Its result is in the alert's events."
        severity_column_name = "AlertSeverity"
        dynamic_properties = [
          { name = "AlertLink", value = "ResultsLink" },
          { name = "ProductName", value = "Product" },
        ]
      }]

      custom_details = { SplunkSearchId = "SearchId", LogicAppRunId = "RunId" }

      entity_mappings = [
        { entity_type = "Account", field_mappings = [{ identifier = "Name", column_name = "AccountName" }] },
        { entity_type = "Host", field_mappings = [{ identifier = "HostName", column_name = "HostName" }] },
        { entity_type = "IP", field_mappings = [{ identifier = "Address", column_name = "IpAddress" }] },
      ]

      incident = { create_incident_enabled = true }
    }
  }

  scheduled_alert_rules = {
    "Splunk alert not written" = {
      description       = "The Logic App took an alert from Splunk and could not write it to SplunkAlerts_CL, so no incident was raised for it. Open the failed run in the Logic App's run history to see why, then resubmit it."
      query             = local.not_written_query
      severity          = "Medium"
      query_frequency   = "PT15M"
      query_period      = "PT2H"
      trigger_operator  = "GreaterThan"
      trigger_threshold = 0
      event_grouping    = { aggregation_method = "SingleAlert" }
      incident          = { create_incident_enabled = true }
    }
  }
}
