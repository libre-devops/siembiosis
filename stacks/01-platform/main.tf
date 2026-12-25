# What both directions share: the Microsoft Sentinel workspace, the tables Splunk's alerts and events
# land in, and the endpoint and rule that shape the alerts on the way. Blocks are ordered by dependency.
#
# The workspace and the data collection endpoint answer on their public addresses and take a
# Microsoft Entra ID sign-in only: there is no workspace key to leak. docs/design.md says why the
# private tier leaves them that way.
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

  resource_groups = [{ name = local.resource_group_name, location = var.location, tags = merge(module.tags.tags, { "hidden-title" = "siembiosis platform" }) }]
}

module "log_analytics" {
  source  = "libre-devops/log-analytics-workspace/azurerm"
  version = "~> 5.3"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = merge(module.tags.tags, { "hidden-title" = "Microsoft Sentinel workspace" })

  log_analytics_workspaces = {
    (local.workspace_name) = {
      retention_in_days = var.workspace_retention_days
      daily_quota_gb    = var.workspace_daily_quota_gb

      custom_tables = [
        {
          name        = local.alert_table
          description = "One row per alert Splunk raised."

          # A workspace table spells the type dateTime; a data collection rule stream spells it
          # datetime. The list is held once, in the stream's spelling.
          columns = [for c in local.alert_columns : {
            name        = c.name
            type        = c.type == "datetime" ? "dateTime" : c.type
            description = c.description
          }]
        },
        {
          name        = local.event_table
          description = "One row per raw event Splunk passed on."
          columns = [for c in local.event_columns : {
            name        = c.name
            type        = c.type == "datetime" ? "dateTime" : c.type
            description = c.description
          }]
        }
      ]
    }
  }
}

module "sentinel" {
  source  = "libre-devops/sentinel/azurerm"
  version = "~> 5.0"

  workspace_id = module.log_analytics.workspace_ids[local.workspace_name]
}

# A caller posts rows to the endpoint and names the rule. It needs a Microsoft Entra ID token and
# Monitoring Metrics Publisher on the rule; there is no key. The table has to exist before the rule,
# hence the depends_on.
module "data_collection" {
  source  = "libre-devops/data-collection/azurerm"
  version = "~> 5.2"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location

  # The module tags the endpoint and the rule alike, so they share one title.
  tags = merge(module.tags.tags, { "hidden-title" = "${local.alert_table} ingestion" })

  data_collection_endpoints = {
    (local.dce_name) = {
      description = "Logs ingestion for ${local.alert_table}."
    }
  }

  data_collection_rules = {
    (local.dcr_name) = {
      description              = "Shapes Splunk's alerts into ${local.alert_table}."
      data_collection_endpoint = local.dce_name

      stream_declarations = {
        (local.alert_stream) = {
          columns = [for c in local.alert_columns : { name = c.from, type = c.type }]
        }
      }

      destinations = {
        log_analytics = [
          { name = "sentinel", workspace_resource_id = module.log_analytics.workspace_ids[local.workspace_name] }
        ]
      }

      data_flows = [
        {
          streams       = [local.alert_stream]
          destinations  = ["sentinel"]
          transform_kql = local.alert_transform_kql
          output_stream = local.alert_stream
        }
      ]
    }
  }

  depends_on = [module.log_analytics]
}

# The workspace's own logs, the rule's errors (DCRLogErrors) and Sentinel's record of each rule and
# playbook it runs, all sent to the workspace. SentinelHealth's target is read from the onboarding
# id, so it waits for Sentinel.
module "diagnostics" {
  source  = "libre-devops/diagnostic-settings/azurerm"
  version = "~> 5.1"

  log_analytics_workspace_id = module.log_analytics.workspace_ids[local.workspace_name]

  diagnostic_settings = {
    "workspace" = {
      target_resource_id = module.log_analytics.workspace_ids[local.workspace_name]
    }
    "dcr" = {
      target_resource_id = module.data_collection.data_collection_rule_ids[local.dcr_name]
    }
    "sentinel-health" = {
      name               = "diag-sentinel-health"
      target_resource_id = "${regex("(?i)^(.*)/providers/Microsoft\\.SecurityInsights/onboardingStates/[^/]+$", module.sentinel.onboarding_id)[0]}/providers/Microsoft.SecurityInsights/settings/SentinelHealth"
      enable_all_metrics = false
    }
  }
}
