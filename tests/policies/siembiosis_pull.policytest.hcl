policytest {
  targets = ["siembiosis_pull.policy.hcl"]
}

locals {
  subscription = "/subscriptions/00000000-0000-0000-0000-000000000000"
  roles        = "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Authorization/roleDefinitions"
  group        = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-dev-003"
  namespace    = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-dev-003/providers/Microsoft.EventHub/namespaces/evhns-sym-uks-dev-abcd-003"
}

# What 03-to-splunk builds: Splunk's app registration reads one hub.
resource "azurerm_role_assignment" "splunk_reads_one_hub" {
  attrs = {
    role_definition_name = "Azure Event Hubs Data Receiver"
    role_definition_id   = null
    scope                = "${local.namespace}/eventhubs/evh-defender"
  }
}

# The same role given by its id, on the namespace.
resource "azurerm_role_assignment" "splunk_reads_the_namespace_by_role_id" {
  attrs = {
    role_definition_name = null
    role_definition_id   = "${local.roles}/a638d3c7-ab3a-418d-83e6-5f17a39d4fde"
    scope                = local.namespace
  }
}

# Another role on a resource group is not this policy's business.
resource "azurerm_role_assignment" "reader_on_the_resource_group" {
  attrs = {
    role_definition_name = "Reader"
    role_definition_id   = null
    scope                = local.group
  }
}

resource "azurerm_role_assignment" "splunk_may_send_to_a_hub" {
  expect_failure = true
  attrs = {
    role_definition_name = "Azure Event Hubs Data Sender"
    role_definition_id   = null
    scope                = "${local.namespace}/eventhubs/evh-defender"
  }
}

resource "azurerm_role_assignment" "splunk_owns_a_hub_by_role_id" {
  expect_failure = true
  attrs = {
    role_definition_name = null
    role_definition_id   = "${local.roles}/F526A384-B230-433A-B45C-95F59C4A2DEC"
    scope                = "${local.namespace}/eventhubs/evh-defender"
  }
}

resource "azurerm_role_assignment" "splunk_reads_every_hub_in_the_resource_group" {
  expect_failure = true
  attrs = {
    role_definition_name = "Azure Event Hubs Data Receiver"
    role_definition_id   = null
    scope                = local.group
  }
}

resource "azurerm_role_assignment" "splunk_reads_every_hub_in_the_subscription_by_role_id" {
  expect_failure = true
  attrs = {
    role_definition_name = null
    role_definition_id   = "${local.roles}/a638d3c7-ab3a-418d-83e6-5f17a39d4fde"
    scope                = local.subscription
  }
}

# What 03-to-splunk builds: SecurityIncident.Read.All on Microsoft Graph.
resource "azuread_app_role_assignment" "reads_incidents" {
  attrs = {
    app_role_id = "45cc0394-e837-488b-a098-1918f48d186c"
  }
}

# SecurityIncident.ReadWrite.All.
resource "azuread_app_role_assignment" "changes_incidents" {
  expect_failure = true
  attrs = {
    app_role_id = "34bf0e97-1971-4929-b999-9e2442d941d7"
  }
}

# SecurityAlert.ReadWrite.All, in capitals.
resource "azuread_app_role_assignment" "changes_alerts" {
  expect_failure = true
  attrs = {
    app_role_id = "ED4FCA05-BE46-441F-9803-1873825F8FDB"
  }
}

# What 03-to-splunk builds from sentinel_tables.
resource "azurerm_log_analytics_data_export_rule" "sentinel_incidents_and_alerts" {
  attrs = {
    table_names = ["SecurityIncident", "SecurityAlert"]
  }
}

resource "azurerm_log_analytics_data_export_rule" "splunks_alerts_sent_back" {
  expect_failure = true
  attrs = {
    table_names = ["SecurityIncident", "SplunkAlerts_CL"]
  }
}

resource "azurerm_log_analytics_data_export_rule" "splunks_events_sent_back_in_lower_case" {
  expect_failure = true
  attrs = {
    table_names = ["splunkevents_cl"]
  }
}
