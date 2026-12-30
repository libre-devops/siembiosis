output "events_rule_id" {
  description = "Resource id of the data collection rule for Splunk's raw events. 02-splunk takes it to put the agent on its server."
  value       = module.events_rule.data_collection_rule_ids[local.events_rule_name]
}

output "incidents_logic_app_id" {
  description = "Resource id of the Logic App that changes an incident as Splunk asks. Null without sync_back."
  value       = try(module.logic_app.ids[local.changes_logic_app_name], null)
}

output "logic_app_id" {
  description = "Resource id of the Logic App that takes Splunk's alerts."
  value       = module.logic_app.ids[local.logic_app_name]
}

output "resource_group_name" {
  description = "Name of the resource group this stack builds in."
  value       = module.rg.names[local.resource_group_name]
}

output "splunk_settings" {
  description = "What the Splunk team needs besides the webhook's address. The address is signed, so it is not here: `ldo-siem webhook show` prints it."
  value = {
    trigger            = "For each result"
    webhook_allow_list = try("^${replace(module.logic_app.access_endpoints[local.logic_app_name], ".", "\\.")}/triggers/", null)
    # The second webhook's, with sync_back: the search that sends changes posts to another Logic App.
    incidents_webhook_allow_list = try("^${replace(module.logic_app.access_endpoints[local.changes_logic_app_name], ".", "\\.")}/triggers/", null)
  }
}

output "vector_settings" {
  description = "The settings file splunk-server/vector.yaml reads, for a server without Azure Arc. Null without vector_identity. None of it is secret."
  value = var.vector_identity == null ? null : {
    tenant_id               = data.azurerm_client_config.current.tenant_id
    client_id               = local.vector_identity.client_id
    certificate             = local.vector_identity.certificate
    logs_ingestion_endpoint = data.azurerm_monitor_data_collection_endpoint.alerts.logs_ingestion_endpoint
    events_rule             = module.events_rule.data_collection_rule_immutable_ids[local.events_rule_name]
    events_folder           = var.splunk_events_folder
  }
}
