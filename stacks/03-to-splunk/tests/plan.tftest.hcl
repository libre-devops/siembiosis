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

override_data {
  target = data.azurerm_log_analytics_workspace.sentinel
  values = {
    id       = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001/providers/Microsoft.OperationalInsights/workspaces/log-sym-uks-default-001"
    location = "uksouth"
  }
}

# The export module has a check on its hub's id, which a plan does not know yet. That is a warning in a
# plan, but a test counts it as a failure.
override_resource {
  target          = module.event_hubs.azurerm_eventhub.this
  override_during = plan
  values          = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-003/providers/Microsoft.EventHub/namespaces/evhns-sym-uks-default-bclj-003/eventhubs/evh-sentinel" }
}

run "one_hub_that_only_splunk_reads" {
  command = plan

  assert {
    condition     = toset(keys(module.event_hubs.hub_ids)) == toset(["${local.namespace_name}/evh-defender"])
    error_message = "One hub, for Defender's stream."
  }

  assert {
    condition     = toset(keys(module.event_hubs.consumer_group_ids)) == toset(["${local.namespace_name}/evh-defender/cgrp-splunk"])
    error_message = "Splunk reads through a consumer group of its own, so that another reader never takes its place."
  }

  assert {
    condition     = output.splunk_settings.event_hub_namespace == "${local.namespace_name}.servicebus.windows.net" && output.splunk_settings.consumer_group == "cgrp-splunk"
    error_message = "The Splunk team is handed the names they type in."
  }

  assert {
    condition     = local.app_name == "sp-sym-uks-default-splunk"
    error_message = "04-to-sentinel looks for the app registration under this name, when Vector is to sign in as it. 05-observability watches its sign-ins under it."
  }

  assert {
    condition     = local.namespace_name == "evhns-sym-uks-default-bclj-003" && local.resource_group_name == "rg-sym-uks-default-003"
    error_message = "05-observability looks for the namespace under this name, and works its four letters out the same way."
  }
}

run "nothing_optional_is_built_by_default" {
  command = plan

  assert {
    condition     = length(module.private_endpoint) == 0 && length(module.private_dns_zone) == 0 && length(module.defender_storage) == 0 && length(module.splunk_reads_the_storage) == 0
    error_message = "No private endpoint and no storage account unless they are asked for."
  }

  # Without it the stack also stands on its own, with no 01-platform.
  assert {
    condition     = length(module.sentinel_export) == 0 && length(data.azurerm_log_analytics_workspace.sentinel) == 0 && output.splunk_settings.sentinel_hub_name == null
    error_message = "No Sentinel table leaves the workspace unless it is listed."
  }

  assert {
    condition     = output.defender_stream_target.storage_account_id == null
    error_message = "With no storage account, there is none to stream to."
  }

  # Nor does it need 02-splunk.
  assert {
    condition     = length(data.azurerm_virtual_network.test_server) == 0 && length(data.azurerm_subnet.test_server) == 0
    error_message = "02-splunk's network is not looked for unless test_server_enabled says it is there."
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

# 02-splunk's network is found by the names that stack gives it, so nobody copies an id across.
run "the_test_server_gets_a_private_endpoint_in_its_own_network" {
  command = plan

  variables {
    test_server_enabled = true
  }

  override_data {
    target = data.azurerm_virtual_network.test_server
    values = {
      id       = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-002/providers/Microsoft.Network/virtualNetworks/vnet-sym-uks-default-002"
      location = "uksouth"
    }
  }

  override_data {
    target = data.azurerm_subnet.test_server
    values = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-002/providers/Microsoft.Network/virtualNetworks/vnet-sym-uks-default-002/subnets/snet-pep-vnet-sym-uks-default-002" }
  }

  assert {
    condition     = data.azurerm_subnet.test_server[0].name == "snet-pep-vnet-sym-uks-default-002" && data.azurerm_subnet.test_server[0].virtual_network_name == "vnet-sym-uks-default-002" && data.azurerm_subnet.test_server[0].resource_group_name == "rg-sym-uks-default-002"
    error_message = "The subnet is looked for under the names 02-splunk gives it."
  }

  assert {
    condition     = local.private_endpoint.subnet_id == data.azurerm_subnet.test_server[0].id && local.private_endpoint.virtual_network_id == data.azurerm_virtual_network.test_server[0].id
    error_message = "The endpoint goes in the subnet that was found, and its name resolves in the server's network."
  }

  assert {
    condition     = length(module.private_endpoint) == 1 && length(module.private_dns_zone) == 1
    error_message = "One private endpoint, and a zone linked to the server's network."
  }
}

run "the_test_server_s_network_and_one_of_your_own_is_refused" {
  command = plan

  variables {
    test_server_enabled = true
    private_endpoint = {
      subnet_id          = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-splunk/providers/Microsoft.Network/virtualNetworks/vnet-splunk/subnets/snet-private-endpoints"
      virtual_network_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-splunk/providers/Microsoft.Network/virtualNetworks/vnet-splunk"
    }
  }

  expect_failures = [var.test_server_enabled]
}

run "a_test_server_in_another_region_is_refused" {
  command = plan

  variables {
    test_server_enabled = true
    location            = "ukwest"
  }

  override_data {
    target = data.azurerm_virtual_network.test_server
    values = { location = "uksouth" }
  }

  expect_failures = [data.azurerm_virtual_network.test_server]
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

run "splunk_may_hold_two_certificates_while_it_changes_over" {
  command = plan

  variables {
    splunk_certificate        = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    splunk_second_certificate = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n"
  }

  assert {
    condition     = toset(keys(module.splunk_app.client_certificate_key_ids)) == toset(["sp-sym-uks-default-splunk|splunk", "sp-sym-uks-default-splunk|second"])
    error_message = "The app registration holds both, each in a place of its own."
  }
}

run "the_second_certificate_alone_is_enough" {
  command = plan

  variables {
    splunk_second_certificate = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n"
  }

  assert {
    condition     = toset(keys(module.splunk_app.client_certificate_key_ids)) == toset(["sp-sym-uks-default-splunk|second"])
    error_message = "Once the older certificate is retired the other stays where it is, whichever place that is."
  }
}

run "the_same_certificate_twice_is_refused" {
  command = plan

  variables {
    splunk_certificate        = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    splunk_second_certificate = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
  }

  expect_failures = [var.splunk_second_certificate]
}

run "sentinel_tables_share_a_hub_of_their_own" {
  command = plan

  variables {
    sentinel_tables = ["AuditLogs", "SigninLogs"]
  }

  assert {
    condition     = toset(keys(module.event_hubs.hub_ids)) == toset(["${local.namespace_name}/evh-defender", "${local.namespace_name}/evh-sentinel"])
    error_message = "A different add-on reads each hub, so Sentinel's tables are kept apart from Defender's."
  }

  assert {
    condition     = toset(module.sentinel_export[0].exported_tables) == toset(["AuditLogs", "SigninLogs"]) && output.splunk_settings.sentinel_hub_name == "evh-sentinel"
    error_message = "The tables listed are sent, and no others."
  }
}

run "a_table_splunk_fills_is_never_sent_back" {
  command = plan

  variables {
    sentinel_tables = ["SigninLogs", "SplunkAlerts_CL"]
  }

  expect_failures = [var.sentinel_tables]
}

run "a_workspace_in_another_region_is_refused" {
  command = plan

  variables {
    sentinel_tables = ["SigninLogs"]
    location        = "ukwest"
  }

  expect_failures = [data.azurerm_log_analytics_workspace.sentinel]
}
