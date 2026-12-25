output "logic_app_id" {
  description = "Resource id of the Logic App that takes Splunk's alerts."
  value       = module.logic_app.ids[local.logic_app_name]
}

output "resource_group_name" {
  description = "Name of the resource group this stack builds in."
  value       = module.rg.names[local.resource_group_name]
}

output "splunk_settings" {
  description = "What the Splunk team needs besides the webhook's address. The address is signed, so it is not here: `just webhook` prints it."
  value = {
    trigger            = "For each result"
    webhook_allow_list = try("^${replace(module.logic_app.access_endpoints[local.logic_app_name], ".", "\\.")}/triggers/", null)
  }
}
