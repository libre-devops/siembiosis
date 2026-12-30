# Plans the add-ons' setup with every provider mocked: no Azure sign-in, no Bastion and no Ansible.

mock_provider "ansible" {}
mock_provider "azapi" {}
mock_provider "azuread" {}
mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = {
      subscription_id = "00000000-0000-0000-0000-000000000000"
      tenant_id       = "11111111-1111-4111-8111-111111111111"
      object_id       = "00000000-0000-0000-0000-000000000000"
    }
  }
}
mock_provider "local" {}

override_data {
  target = data.azurerm_resource_group.test_server
  values = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-002" }
}

override_data {
  target = data.azurerm_virtual_machine.test_server
  values = {
    id       = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-002/providers/Microsoft.Compute/virtualMachines/vm-app-sym-uks-default-002"
    location = "uksouth"
  }
}

override_data {
  target = data.azapi_resource.test_server
  values = { output = { build = "33333333-3333-4333-8333-333333333333" } }
}

override_data {
  target = data.azurerm_subnet.bastion
  values = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-002/providers/Microsoft.Network/virtualNetworks/vnet-sym-uks-default-002/subnets/AzureBastionSubnet" }
}

override_data {
  target = data.azuread_application.splunk
  values = { client_id = "22222222-2222-4222-8222-222222222222" }
}

run "nothing_is_done_without_a_test_server" {
  command = plan

  assert {
    condition     = length(module.bastion_session) == 0 && length(module.splunk_addons) == 0
    error_message = "With no test server there is no Bastion and no role to run."
  }

  assert {
    condition     = length(data.azurerm_virtual_machine.test_server) == 0 && length(data.azuread_application.splunk) == 0
    error_message = "With no test server nothing is looked for, so the plan cannot fail on what is not there."
  }

  assert {
    condition     = length(output.inputs) == 0 && output.session == null
    error_message = "With no test server the stack says it has done nothing."
  }
}

# The names 02-splunk and 03-to-splunk give things. Change one there and it changes here.
run "the_server_and_what_splunk_signs_in_as_are_found_by_name" {
  command = plan

  variables {
    test_server_enabled = true
  }

  assert {
    condition     = local.test_server_rg_name == "rg-sym-uks-default-002" && local.test_server_vnet_name == "vnet-sym-uks-default-002" && local.test_server_vm_name == "vm-app-sym-uks-default-002"
    error_message = "02-splunk gives its resource group, its network and its server these names."
  }

  assert {
    condition     = data.azurerm_subnet.bastion[0].name == "AzureBastionSubnet" && data.azurerm_subnet.bastion[0].virtual_network_name == "vnet-sym-uks-default-002"
    error_message = "The Bastion goes in the subnet 02-splunk keeps for one."
  }

  assert {
    condition     = local.app_name == "sp-sym-uks-default-splunk" && local.namespace == "evhns-sym-uks-default-bclj-003.servicebus.windows.net"
    error_message = "03-to-splunk gives the app registration and the namespace these names."
  }
}

run "the_bastion_is_there_for_the_apply_and_reaches_the_server_alone" {
  command = plan

  variables {
    test_server_enabled = true
  }

  assert {
    condition     = module.bastion_session[0].configured && module.bastion_session[0].bastion_name == "bas-sym-uks-default-006"
    error_message = "Every apply opens a session, with a Bastion that carries this stack's number."
  }

  assert {
    condition     = keys(module.bastion_session[0].ansible_hosts) == tolist(["vm-app-sym-uks-default-002"])
    error_message = "The session reaches the Splunk server and nothing else."
  }

  assert {
    condition     = module.bastion_session[0].ansible_hosts["vm-app-sym-uks-default-002"].triggers.build == "33333333-3333-4333-8333-333333333333"
    error_message = "A server that is built again is met as a new one, with a new SSH host key."
  }

  assert {
    condition     = alltrue([for host in values(module.bastion_session[0].ansible_hosts) : host.user == null && host.private_key_file == null])
    error_message = "Sign-in is with Microsoft Entra ID. No key is fetched from the vault."
  }
}

run "no_secret_passes_through_terraform" {
  command = plan

  variables {
    test_server_enabled = true
  }

  assert {
    condition     = local.role_vars.splunk_microsoft_addons_password_file == "/run/siembiosis/splunk.password" && local.role_vars.splunk_microsoft_addons_certificate_file == "/etc/siembiosis/siembiosis.bundle.pem"
    error_message = "The role reads Splunk's password and the certificate's key from the files 02-splunk's server keeps them in."
  }

  assert {
    condition     = length(setintersection(keys(local.role_vars), ["splunk_microsoft_addons_password", "splunk_microsoft_addons_token", "splunk_microsoft_addons_client_secret", "splunk_microsoft_addons_certificate_password"])) == 0
    error_message = "The role is given where the secrets are, and never a secret."
  }

  assert {
    condition     = local.role_vars.splunk_microsoft_addons_tenant_id == "11111111-1111-4111-8111-111111111111" && local.role_vars.splunk_microsoft_addons_client_id == "22222222-2222-4222-8222-222222222222"
    error_message = "The add-ons sign in as the app registration 03-to-splunk made, in this tenant."
  }
}

run "an_input_for_each_route_that_is_there" {
  command = plan

  variables {
    test_server_enabled = true
  }

  assert {
    condition     = jsonencode(output.inputs) == jsonencode({ Splunk_TA_MS_Security = ["siembiosis_incidents", "siembiosis_defender"], "Splunk_TA_microsoft-cloudservices" = [] })
    error_message = "With no table sent from Microsoft Sentinel there is no hub for one, and no input."
  }

  assert {
    condition     = jsonencode(local.role_vars.splunk_microsoft_addons_incidents) == jsonencode([{ index = "main", interval = 60, name = "siembiosis_incidents" }])
    error_message = "Incidents are collected every minute, into main."
  }

  assert {
    condition = jsonencode(local.role_vars.splunk_microsoft_addons_defender_event_hubs) == jsonencode([{
      consumer_group = "cgrp-splunk"
      event_hub      = "evh-defender"
      index          = "main"
      name           = "siembiosis_defender"
      namespace      = "evhns-sym-uks-default-bclj-003.servicebus.windows.net"
    }])
    error_message = "Defender's events are read from the hub 03-to-splunk keeps for them, with Splunk's own consumer group."
  }
}

run "sentinels_tables_bring_their_input" {
  command = plan

  variables {
    test_server_enabled = true
    sentinel_tables     = ["SecurityIncident", "SecurityAlert"]
    splunk_index        = "microsoft"
  }

  assert {
    condition = jsonencode(local.role_vars.splunk_microsoft_addons_event_hubs) == jsonencode([{
      consumer_group = "cgrp-splunk"
      event_hub      = "evh-sentinel"
      index          = "microsoft"
      name           = "siembiosis_sentinel"
      namespace      = "evhns-sym-uks-default-bclj-003.servicebus.windows.net"
    }])
    error_message = "With tables sent from Microsoft Sentinel, the Cloud Services add-on reads their hub."
  }

  assert {
    condition     = alltrue([for input in concat(local.role_vars.splunk_microsoft_addons_incidents, local.role_vars.splunk_microsoft_addons_defender_event_hubs) : input.index == "microsoft"])
    error_message = "Every input writes to the index named."
  }
}

run "a_server_in_another_region_is_refused" {
  command = plan

  variables {
    test_server_enabled = true
    location            = "ukwest"
  }

  expect_failures = [data.azurerm_virtual_machine.test_server]
}

run "an_index_name_splunk_would_refuse_is_refused" {
  command = plan

  variables {
    splunk_index = "Main Index"
  }

  expect_failures = [var.splunk_index]
}

run "an_interval_too_short_is_refused" {
  command = plan

  variables {
    splunk_incidents_interval = 5
  }

  expect_failures = [var.splunk_incidents_interval]
}
