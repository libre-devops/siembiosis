# What says so when a route stops. Every alert here is about a failure that is otherwise silent: nothing
# breaks loudly when Splunk stops reading or a sender stops sending, and the data is simply not there.
# The rules read the Microsoft Sentinel workspace 01-platform made, and email whoever you name.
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

  resource_groups = [{ name = local.resource_group_name, location = var.location, tags = merge(module.tags.tags, { "hidden-title" = "siembiosis observability" }) }]
}

# One action group, which emails alert_email_addresses. It has no identity: nothing it does needs one.
# With no address the group has no receiver, and the module warns at plan.
module "action_group" {
  source  = "libre-devops/monitor-action-group/azapi"
  version = "~> 5.0"

  resource_group_id = module.rg.ids[local.resource_group_name]
  tags              = module.tags.tags

  # The module puts an entry's own tags in place of the call's, so the title is merged into them.
  action_groups = {
    (local.action_group_name) = {
      short_name = "siembiosis"
      identity   = { type = "None" }
      tags       = merge(module.tags.tags, { "hidden-title" = "Who is told when a route stops" })

      email_receivers = [
        for i, address in var.alert_email_addresses : {
          name          = "email-${i + 1}"
          email_address = address
        }
      ]
    }
  }
}

# The namespace's metrics, sent to the workspace, where the two alerts about the hubs read how many
# messages came in and how many went out. Its logs are not sent: nothing here reads them.
module "hub_metrics" {
  source  = "libre-devops/diagnostic-settings/azurerm"
  version = "~> 5.1"

  log_analytics_workspace_id = data.azurerm_log_analytics_workspace.sentinel.id

  diagnostic_settings = {
    for namespace in data.azurerm_eventhub_namespace.to_splunk : "hubs" => {
      name               = "diag-siembiosis-observability"
      target_resource_id = namespace.id
      enable_all_logs    = false
    }
  }
}

# The rules run their queries as their own system-assigned identities, which are given leave to read
# the workspace below, and not as whoever last edited them.
module "alerts" {
  source  = "libre-devops/monitor-alerts/azurerm"
  version = "~> 5.1"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  scheduled_query_alerts = {
    for name, rule in local.alert_rules : name => {
      scopes       = [data.azurerm_log_analytics_workspace.sentinel.id]
      display_name = rule.display_name
      description  = rule.description
      severity     = rule.severity
      enabled      = rule.enabled
      tags         = merge(module.tags.tags, { "hidden-title" = rule.display_name })

      evaluation_frequency = rule.frequency
      window_duration      = rule.window

      # Each query returns a row for each thing that needs a look, so any row at all fires the alert:
      # for a split rule, any row with that value fires that value's alert.
      criteria = {
        query                   = rule.query
        operator                = "GreaterThan"
        threshold               = 0
        time_aggregation_method = "Count"
        dimensions              = [for column in rule.split_by : { name = column, operator = "Include", values = ["*"] }]
      }

      action_group_ids = [module.action_group.ids[local.action_group_name]]

      identity = { type = "SystemAssigned" }

      auto_mitigation_enabled   = rule.resolves
      query_time_range_override = rule.lookback
    }
  }

  # The other alerts read the workspace, so none of them can say that the workspace is down. An
  # activity log alert is scoped to the subscription and filtered by its criteria, and the module
  # makes it global, as Azure requires.
  activity_log_alerts = {
    (local.ala_workspace_down_name) = {
      scopes           = ["/subscriptions/${data.azurerm_client_config.current.subscription_id}"]
      description      = "Azure Resource Health reports the Microsoft Sentinel workspace unavailable or degraded, through Azure's doing and not a change of yours. Nothing reaches Sentinel meanwhile, and the other alerts cannot run."
      enabled          = var.alert_workspace_down_enabled
      tags             = merge(module.tags.tags, { "hidden-title" = "The Sentinel workspace is down" })
      action_group_ids = [module.action_group.ids[local.action_group_name]]

      criteria = {
        category     = "ResourceHealth"
        resource_ids = [data.azurerm_log_analytics_workspace.sentinel.id]
        resource_health = {
          current = ["Unavailable", "Degraded"]
          reason  = ["PlatformInitiated", "Unknown"]
        }
      }
    }
  }
}

# Log Analytics Reader on the workspace lets each rule's identity run its query. The identities are
# new, so the directory check is skipped and replication lag does not fail the apply. Each rule has an
# entry of its own, because the module keys an entry's assignments by each principal's place in its
# list: in one shared list, taking a rule away would delete and remake the other rules' assignments.
module "alert_rules_read_the_workspace" {
  source  = "libre-devops/role-assignment/azurerm"
  version = "~> 5.3"

  role_assignments = {
    for name in keys(local.alert_rules) : name => {
      scope                            = data.azurerm_log_analytics_workspace.sentinel.id
      principal_ids                    = [module.alerts.scheduled_query_alert_identities[name].principal_id]
      role_names                       = ["Log Analytics Reader"]
      principal_type                   = "ServicePrincipal"
      skip_service_principal_aad_check = true
      description                      = "Lets the alert rule query the Microsoft Sentinel workspace."
    }
  }
}
