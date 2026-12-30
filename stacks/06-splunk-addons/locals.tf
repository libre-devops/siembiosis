locals {
  env = terraform.workspace

  # The names 02-splunk gives its resource group, its network and its server.
  test_server_rg_name   = "rg-${var.short}-${var.loc}-${local.env}-002"
  test_server_vnet_name = "vnet-${var.short}-${var.loc}-${local.env}-002"
  test_server_vm_name   = "vm-app-${var.short}-${var.loc}-${local.env}-002"

  # The names 03-to-splunk gives the app registration Splunk signs in as, its namespace and its hubs.
  app_name       = "sp-${var.short}-${var.loc}-${local.env}-splunk"
  unique         = join("", [for i in range(4) : substr("abcdefghijklmnop", parseint(substr(sha256(data.azurerm_client_config.current.subscription_id), i, 1), 16), 1)])
  namespace      = "evhns-${var.short}-${var.loc}-${local.env}-${local.unique}-003.servicebus.windows.net"
  defender_hub   = "evh-defender"
  sentinel_hub   = "evh-sentinel"
  consumer_group = "cgrp-splunk"

  # The Bastion is this stack's, and is in the server's resource group only while an apply runs.
  bastion_name = "bas-${var.short}-${var.loc}-${local.env}-006"

  # Where 02-splunk's server keeps what Splunk signs in with. Neither file leaves the server: the role
  # reads both there.
  certificate_file = "/etc/siembiosis/siembiosis.bundle.pem"
  password_file    = "/run/siembiosis/splunk.password"

  # One account in each add-on, and an input for each route into Splunk.
  account = "siembiosis"
  role_vars = {
    splunk_microsoft_addons_password_file    = local.password_file
    splunk_microsoft_addons_certificate_file = local.certificate_file
    # Splunk listens on the server only, with the certificate it ships with.
    splunk_microsoft_addons_validate_certs = false
    # A server that was built a moment ago is still starting Splunk.
    splunk_microsoft_addons_wait      = 900
    splunk_microsoft_addons_tenant_id = data.azurerm_client_config.current.tenant_id
    splunk_microsoft_addons_client_id = one(data.azuread_application.splunk[*].client_id)
    splunk_microsoft_addons_account   = local.account
    splunk_microsoft_addons_incidents = [{
      name     = "siembiosis_incidents"
      index    = var.splunk_index
      interval = var.splunk_incidents_interval
    }]
    splunk_microsoft_addons_defender_event_hubs = [{
      name           = "siembiosis_defender"
      namespace      = local.namespace
      event_hub      = local.defender_hub
      consumer_group = local.consumer_group
      index          = var.splunk_index
    }]
    splunk_microsoft_addons_event_hubs = length(var.sentinel_tables) == 0 ? [] : [{
      name           = "siembiosis_sentinel"
      namespace      = local.namespace
      event_hub      = local.sentinel_hub
      consumer_group = local.consumer_group
      index          = var.splunk_index
    }]
  }
}
