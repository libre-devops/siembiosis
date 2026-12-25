output "defender_stream_target" {
  description = "Where Defender streams to: resource ids for scripts/defender_stream.py."
  value = {
    event_hub_namespace_id = module.event_hubs.namespace_ids[local.namespace_name]
    event_hub_name         = local.defender_hub
    storage_account_id     = one(module.defender_storage[*].ids[local.storage_account_name])
  }
}

output "splunk_identity" {
  description = "The app registration Splunk signs in as. 04-to-sentinel takes it as vector_identity, for a Splunk server without Azure Arc."
  value = {
    client_id = module.splunk_app.client_ids[local.app_name]
    object_id = module.splunk_app.service_principal_object_ids[local.app_name]
  }
}

output "splunk_settings" {
  description = "What the Splunk team types into the Splunk Add-on for Microsoft Security and, when sentinel_hub_name is set, the Splunk Add-on for Microsoft Cloud Services. None of it is secret."
  value = {
    tenant_id           = data.azurerm_client_config.current.tenant_id
    client_id           = module.splunk_app.client_ids[local.app_name]
    event_hub_namespace = "${local.namespace_name}.servicebus.windows.net"
    defender_hub_name   = local.defender_hub
    sentinel_hub_name   = contains(local.hubs, local.sentinel_hub) ? local.sentinel_hub : null
    consumer_group      = local.consumer_group
  }
}
