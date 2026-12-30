# What Splunk sends to Microsoft Sentinel. Its alerts are posted to a Logic App, and analytics rules turn
# them into incidents. Its raw events are read from files on the Splunk server. The tables, and the data
# collection rule for the alerts, are 01-platform's.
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

  workflows = merge(
    {
      (local.logic_app_name) = {
        title      = "HTTP - Splunk alerts to ${replace(local.alert_stream, "Custom-", "")}"
        definition = local.definition
        parameters = {
          logs_ingestion_uri = { type = "String", value = local.logs_ingestion_uri }
        }
        access_control = { trigger = { allowed_ips = local.callers } }
      }
    },
    # With sync_back, a second one changes an incident as Splunk asks. The same callers and no others.
    {
      for name in var.sync_back ? [local.changes_logic_app_name] : [] : name => {
        title      = "HTTP - Splunk incident changes to Microsoft Sentinel"
        definition = local.changes_definition
        parameters = {
          incidents_uri = { type = "String", value = local.incidents_uri }
        }
        access_control = { trigger = { allowed_ips = local.callers } }
      }
    },
  )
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

# The one thing the second Logic App may do: read and change incidents, in the one workspace. Microsoft's
# own role for the work, Microsoft Sentinel Responder, also reads every table and runs playbooks, so the
# role is made here with the two actions and no more. It is kept in the resource group 01-platform built,
# which is as low as Azure keeps a role, and given at the workspace.
module "logic_app_changes_incidents" {
  source  = "libre-devops/role-assignment/azurerm"
  version = "~> 5.3"

  role_definitions = {
    for name in var.sync_back ? [local.incident_role_name] : [] : name => {
      scope       = data.azurerm_resource_group.platform.id
      description = "Read and change the incidents of Microsoft Sentinel, and nothing else. SIEMbiosis made it for the Logic App ${local.changes_logic_app_name}, which changes an incident as Splunk asks."
      permissions = {
        actions = ["Microsoft.SecurityInsights/incidents/read", "Microsoft.SecurityInsights/incidents/write"]
      }
    }
  }

  role_assignments = {
    for label in var.sync_back ? ["incidents"] : [] : label => {
      scope                = data.azurerm_log_analytics_workspace.sentinel.id
      principal_ids        = [module.logic_app.identities[local.changes_logic_app_name].principal_id]
      principal_type       = "ServicePrincipal"
      role_definition_keys = [local.incident_role_name]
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

  scheduled_alert_rules = merge({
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
    }, {
    for name in var.sync_back ? ["Splunk incident change not made"] : [] : name => {
      description       = "Somebody changed an incident in Splunk, and the Logic App could not make the same change in Microsoft Sentinel. Open the failed run in the Logic App's run history to see why. A run that was cancelled is not here: Sentinel's own change stood. Splunk sends a change three times, twenty minutes apart, and then gives up."
      query             = local.not_changed_query
      severity          = "Medium"
      query_frequency   = "PT15M"
      query_period      = "PT2H"
      trigger_operator  = "GreaterThan"
      trigger_threshold = 0
      event_grouping    = { aggregation_method = "SingleAlert" }
      incident          = { create_incident_enabled = true }
    }
  })
}

# --- Raw events ------------------------------------------------------------------------------------

# Splunk writes the events its team picks to a folder on its own server, as lines of JSON. Azure Monitor
# Agent reads the folder and signs in as the server, which outside Azure takes Azure Arc. A server without
# Azure Arc runs Vector in its place, and Vector posts the same lines to the same rule.
module "events_rule" {
  source  = "libre-devops/data-collection/azurerm"
  version = "~> 5.2"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = merge(module.tags.tags, { "hidden-title" = "${local.event_table} ingestion" })

  data_collection_rules = {
    (local.events_rule_name) = {
      description                 = "Shapes Splunk's raw events into ${local.event_table}."
      data_collection_endpoint_id = data.azurerm_monitor_data_collection_endpoint.alerts.id

      stream_declarations = {
        (local.event_stream) = {
          columns = [for name, type in local.event_properties : { name = name, type = type }]
        }
      }

      data_sources = {
        log_files = [
          for year, files in local.event_files :
          { name = "splunk-events-${year}", streams = [local.event_stream], file_patterns = files, format = "json" }
        ]
      }

      destinations = {
        log_analytics = [
          { name = "sentinel", workspace_resource_id = data.azurerm_log_analytics_workspace.sentinel.id }
        ]
      }

      data_flows = [
        {
          streams       = [local.event_stream]
          destinations  = ["sentinel"]
          transform_kql = local.event_transform_kql
          output_stream = "Custom-${local.event_table}"
        }
      ]
    }
  }

  # The agent on each of these servers fetches the rule and starts reading.
  data_collection_rule_associations = {
    for name, id in var.splunk_server_ids : "dcra-splunk-events-${name}" => {
      target_resource_id = id
      rule               = local.events_rule_name
      description        = "Splunk's raw events, to Microsoft Sentinel."
    }
  }
}

# The rule's errors (DCRLogErrors), sent to the workspace: a row the rule could not write is dropped,
# and this is the only record of it. 01-platform does the same for the rule that takes alerts.
module "diagnostics" {
  source  = "libre-devops/diagnostic-settings/azurerm"
  version = "~> 5.1"

  log_analytics_workspace_id = data.azurerm_log_analytics_workspace.sentinel.id

  diagnostic_settings = {
    "events-rule" = {
      target_resource_id = module.events_rule.data_collection_rule_ids[local.events_rule_name]
    }
  }
}

module "vector_writes_events" {
  source  = "libre-devops/role-assignment/azurerm"
  version = "~> 5.3"
  count   = var.vector_identity == null ? 0 : 1

  role_assignments = {
    events = {
      scope          = module.events_rule.data_collection_rule_ids[local.events_rule_name]
      principal_ids  = [local.vector_identity.object_id]
      principal_type = "ServicePrincipal"
      role_names     = ["Monitoring Metrics Publisher"]
    }
  }
}
