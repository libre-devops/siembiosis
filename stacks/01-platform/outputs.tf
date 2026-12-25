output "alert_stream_name" {
  description = "Name of the stream that carries Splunk's alerts through the data collection rule."
  value       = local.alert_stream
}

output "alert_table_name" {
  description = "Name of the table that holds one row per Splunk alert."
  value       = local.alert_table
}

output "data_collection_rule_id" {
  description = "Resource id of the data collection rule. A caller needs Monitoring Metrics Publisher on it."
  value       = module.data_collection.data_collection_rule_ids[local.dcr_name]
}

output "logs_ingestion_uri" {
  description = "The Logs Ingestion API address an alert is posted to: endpoint, rule and stream in one. It holds no secret; a caller still needs a Microsoft Entra ID token and the role on the rule."
  value = format(
    "%s/dataCollectionRules/%s/streams/%s?api-version=2023-01-01",
    module.data_collection.data_collection_endpoints[local.dce_name].logs_ingestion_endpoint,
    module.data_collection.data_collection_rule_immutable_ids[local.dcr_name],
    local.alert_stream,
  )
}

output "resource_group_id" {
  description = "Resource id of the platform resource group."
  value       = module.rg.ids[local.resource_group_name]
}

output "sentinel_onboarding_id" {
  description = "Resource id of the Microsoft Sentinel onboarding on the workspace."
  value       = module.sentinel.onboarding_id
}

output "workspace_id" {
  description = "Resource id of the Microsoft Sentinel workspace."
  value       = module.log_analytics.workspace_ids[local.workspace_name]
}
