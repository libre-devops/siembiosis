output "inputs" {
  description = "The inputs the add-ons have on the test server, by add-on. Empty when there is no test server."
  value = var.test_server_enabled ? {
    Splunk_TA_MS_Security = concat(
      local.role_vars.splunk_microsoft_addons_incidents[*].name,
      local.role_vars.splunk_microsoft_addons_defender_event_hubs[*].name,
    )
    "Splunk_TA_microsoft-cloudservices" = local.role_vars.splunk_microsoft_addons_event_hubs[*].name
  } : {}
}

output "session" {
  description = "How to close a session that a failed run left open, without waiting for the next apply: run close_script with working_directory as its one argument. Null when there is no test server."
  value = var.test_server_enabled ? {
    bastion_name      = module.bastion_session[0].bastion_name
    close_script      = module.bastion_session[0].close_script
    working_directory = module.bastion_session[0].working_directory
  } : null
}
