# Plans the Defender half with every provider mocked: no Azure sign-in and nothing created.

mock_provider "azuread" {}
mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = {
      subscription_id = "00000000-0000-0000-0000-000000000000"
      tenant_id       = "00000000-0000-0000-0000-000000000000"
      object_id       = "00000000-0000-0000-0000-000000000000"
    }
  }
}
mock_provider "random" {}
mock_provider "time" {}

# The module looks the permission's id up in the tenant, and a mocked tenant knows none.
override_data {
  target = module.splunk_app.data.azuread_application_published_app_ids.well_known
  values = { result = { MicrosoftGraph = "00000003-0000-0000-c000-000000000000" } }
}

override_data {
  target = module.splunk_app.data.azuread_service_principal.msgraph
  values = {
    object_id    = "00000000-0000-0000-0000-000000000003"
    app_role_ids = { "SecurityIncident.Read.All" = "45cc0394-e837-488b-a098-1918f48d186c" }
  }
}

run "one_hub_that_only_splunk_reads" {
  command = plan

  assert {
    condition     = toset(keys(module.event_hubs.hub_ids)) == toset(["${local.namespace_name}/defender"])
    error_message = "One hub, for Defender's stream."
  }

  assert {
    condition     = toset(keys(module.event_hubs.consumer_group_ids)) == toset(["${local.namespace_name}/defender/splunk"])
    error_message = "Splunk reads through a consumer group of its own, so that another reader never takes its place."
  }

  assert {
    condition     = output.splunk_settings.event_hub_namespace == "${local.namespace_name}.servicebus.windows.net" && output.splunk_settings.consumer_group == "splunk"
    error_message = "The Splunk team is handed the names they type in."
  }
}

run "nothing_optional_is_built_by_default" {
  command = plan

  assert {
    condition     = length(module.private_endpoint) == 0 && length(module.private_dns_zone) == 0 && length(module.defender_storage) == 0 && length(module.splunk_reads_the_storage) == 0
    error_message = "No private endpoint and no storage account unless they are asked for."
  }

  assert {
    condition     = output.defender_stream_target.storage_account_id == null
    error_message = "With no storage account, there is none to stream to."
  }
}

run "a_private_endpoint_with_a_zone_of_its_own" {
  command = plan

  variables {
    private_endpoint = {
      subnet_id          = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-splunk/providers/Microsoft.Network/virtualNetworks/vnet-splunk/subnets/snet-private-endpoints"
      virtual_network_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-splunk/providers/Microsoft.Network/virtualNetworks/vnet-splunk"
    }
  }

  assert {
    condition     = length(module.private_endpoint) == 1 && length(module.private_dns_zone) == 1
    error_message = "The stack makes the zone and links it to Splunk's network."
  }
}

run "a_private_endpoint_in_a_zone_you_keep" {
  command = plan

  variables {
    private_endpoint = {
      subnet_id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-splunk/providers/Microsoft.Network/virtualNetworks/vnet-splunk/subnets/snet-private-endpoints"
      private_dns_zone_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-dns/providers/Microsoft.Network/privateDnsZones/privatelink.servicebus.windows.net"
    }
  }

  assert {
    condition     = length(module.private_endpoint) == 1 && length(module.private_dns_zone) == 0
    error_message = "Your own zone is used, and no second one is made."
  }
}

run "a_private_endpoint_nothing_can_resolve_is_refused" {
  command = plan

  variables {
    private_endpoint = {
      subnet_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-splunk/providers/Microsoft.Network/virtualNetworks/vnet-splunk/subnets/snet-private-endpoints"
    }
  }

  expect_failures = [var.private_endpoint]
}

run "defender_can_stream_to_storage_instead" {
  command = plan

  variables {
    defender_storage_enabled = true
  }

  assert {
    condition     = length(module.defender_storage) == 1 && length(module.splunk_reads_the_storage) == 1
    error_message = "The storage account comes with Splunk's permission to read it."
  }
}

run "a_private_key_is_refused" {
  command = plan

  variables {
    splunk_certificate = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"
  }

  expect_failures = [var.splunk_certificate]
}
