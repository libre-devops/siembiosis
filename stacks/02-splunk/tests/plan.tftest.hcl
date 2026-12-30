# Plans the Splunk server with every provider mocked: no Azure sign-in and nothing created.

mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = {
      subscription_id = "00000000-0000-0000-0000-000000000000"
      tenant_id       = "00000000-0000-0000-0000-000000000000"
      object_id       = "00000000-0000-0000-0000-000000000000"
    }
  }
}
mock_provider "azapi" {}
mock_provider "random" {}
mock_provider "time" {}
mock_provider "tls" {}

# The module checks its settings against each other once the VM's id is known. A plan cannot know it
# yet, which a test counts as a failure.
override_module {
  target = module.defender_server_licence
}

run "nothing_can_reach_the_server" {
  command = plan

  assert {
    condition = {
      for name, rule in module.nsg.security_rules :
      name => "${rule.source_address_prefix} to ${rule.destination_address_prefix}, ${join(" ", compact(concat([rule.destination_port_range], tolist(coalesce(rule.destination_port_ranges, [])))))}"
      if rule.direction == "Inbound" && rule.access == "Allow"
      } == {
      AllowSplunkToPrivateEndpointsInbound = "10.60.0.0/25 to 10.60.0.128/25, 443 5671"
      AllowBastionSshInbound               = "10.60.1.0/26 to 10.60.0.0/25, 22"
    }
    error_message = "The security group allows two ways in and no more: the VM's own to the private endpoints, and SSH to the VM from the subnet kept for a Bastion."
  }

  assert {
    condition     = module.network.subnet_address_prefixes["AzureBastionSubnet"] == tolist(["10.60.1.0/26"]) && !contains(keys(module.nsg.subnet_association_ids), "AzureBastionSubnet")
    error_message = "A Bastion's subnet has the name Azure asks for and a range of its own, and Azure's own rules for it, not this security group."
  }

  assert {
    condition     = module.nsg.security_rules["DenyAllInbound"].access == "Deny"
    error_message = "Everything else inbound is denied, other machines in the network included."
  }

  assert {
    condition     = toset(keys(module.nsg.subnet_association_ids)) == toset([local.vm_subnet_name, local.endpoints_subnet_name])
    error_message = "The security group is on both subnets."
  }

  assert {
    condition     = alltrue([for name, nic in module.vm.network_interfaces : alltrue([for ip in nic.ip_configuration : ip.public_ip_address_id == null])])
    error_message = "The VM has no public address of its own."
  }
}

# Whoever comes through a Bastion signs in as themselves. The extension waits for the server's one
# restart, which would otherwise catch it half installed.
run "sign_in_to_the_server_is_with_entra_id" {
  command = plan

  assert {
    condition     = keys(module.entra_login.linux_extension_ids) == [local.vm_name]
    error_message = "The server takes sign-in with Microsoft Entra ID."
  }

  assert {
    condition     = time_sleep.restart.create_duration == "180s"
    error_message = "The extension is installed three minutes after the server is built, once it has restarted."
  }
}

run "a_bastion_subnet_smaller_than_azure_allows_is_refused" {
  command = plan

  variables {
    bastion_address_space = "10.60.1.0/27"
  }

  expect_failures = [var.bastion_address_space]
}

# 03-to-splunk, 04-to-sentinel and 06-splunk-addons find this server by these names. Change one here and
# it changes there.
run "the_later_stacks_find_the_server_by_name" {
  command = plan

  assert {
    condition     = local.resource_group_name == "rg-sym-uks-default-002" && local.vnet_name == "vnet-sym-uks-default-002" && local.endpoints_subnet_name == "snet-pep-vnet-sym-uks-default-002"
    error_message = "03-to-splunk looks for the subnet for private endpoints under these names."
  }

  assert {
    condition     = local.public_ip_name == "pip-sym-uks-default-002"
    error_message = "04-to-sentinel looks for the address the server calls from under this name."
  }

  assert {
    condition     = local.vm_name == "vm-app-sym-uks-default-002" && local.bastion_subnet_name == "AzureBastionSubnet"
    error_message = "06-splunk-addons looks for the server and the subnet for a Bastion under these names."
  }
}

run "the_vault_and_the_files_are_closed_by_default" {
  command = plan

  assert {
    condition     = local.public_side_open == false
    error_message = "With no admin_ip_rules neither has a public side."
  }

  assert {
    condition     = toset(keys(module.private_endpoints.names)) == toset(["blob", "vault"])
    error_message = "The VM reaches both over private endpoints."
  }
}

run "your_address_opens_them_to_you" {
  command = plan

  variables {
    admin_ip_rules = ["203.0.113.7"]
  }

  assert {
    condition     = local.public_side_open == true
    error_message = "An address in admin_ip_rules opens the public side, to that address."
  }
}

run "an_address_range_is_refused" {
  command = plan

  variables {
    admin_ip_rules = ["203.0.113.0/24"]
  }

  expect_failures = [var.admin_ip_rules]
}

# Starting Splunk accepts its terms, and Defender's server licence costs money, so neither happens
# until someone says so.
run "splunk_and_defender_wait_to_be_asked" {
  command = plan

  assert {
    condition     = !strcontains(local.start_script, "touch /etc/siembiosis/splunk-terms-accepted") && strcontains(local.start_script, "systemctl disable --now splunk.service")
    error_message = "Splunk does not start until its terms are accepted."
  }

  assert {
    condition     = !strcontains(local.start_script, "siembiosis-defender") && length(module.defender_server_licence) == 0
    error_message = "Defender is neither installed nor licensed until it is asked for."
  }
}

run "splunk_starts_once_its_terms_are_accepted" {
  command = plan

  variables {
    accept_splunk_terms = true
  }

  assert {
    condition     = strcontains(local.start_script, "touch /etc/siembiosis/splunk-terms-accepted\nsystemctl enable splunk.service\nif [ \"$kernel\" = ready ]; then systemctl start --no-block splunk.service; fi")
    error_message = "Accepting the terms writes the file the service waits for, then starts it on the right kernel."
  }

  assert {
    condition     = length(module.defender_server_licence) == 0
    error_message = "Splunk alone brings no Defender licence."
  }
}

run "defender_brings_its_licence" {
  command = plan

  variables {
    defender_enabled = true
  }

  assert {
    condition     = strcontains(local.start_script, "/usr/local/sbin/siembiosis-defender") && length(module.defender_server_licence) == 1
    error_message = "Defender is installed, and the VM gets a server licence."
  }
}

run "a_subscription_with_the_plan_keeps_it" {
  command = plan

  variables {
    defender_enabled                = true
    defender_server_licence_enabled = false
  }

  assert {
    condition     = strcontains(local.start_script, "/usr/local/sbin/siembiosis-defender") && length(module.defender_server_licence) == 0
    error_message = "Defender is installed and the subscription's own plan is left alone."
  }
}

run "the_agent_waits_to_be_asked" {
  command = plan

  assert {
    condition     = module.vm.data_collection_rule_id == null
    error_message = "Azure Monitor Agent is not installed until it is asked for, so the stack stands without 04-to-sentinel."
  }
}

# The rule is 04-to-sentinel's. Its id is made from that stack's names, so nobody copies it across.
run "the_agent_fetches_the_rule_04_to_sentinel_makes" {
  command = plan

  variables {
    azure_monitor_agent_enabled = true
  }

  assert {
    condition     = module.vm.data_collection_rule_id == "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-004/providers/Microsoft.Insights/dataCollectionRules/dcr-sym-uks-default-004"
    error_message = "The agent goes on the VM with the rule 04-to-sentinel names dcr-<short>-<loc>-<env>-004."
  }

  assert {
    condition     = module.vm.data_collection_rule_principal_id == null
    error_message = "No second rule is made."
  }
}

# Splunk's key value store is MongoDB 8.0, which does not start on Linux 6.19 or later, and the image's
# kernel is newer than that.
run "the_server_restarts_once_onto_the_kernel_splunk_needs" {
  command = plan

  assert {
    condition     = contains(yamldecode(local.cloud_init).runcmd, ["/usr/local/sbin/siembiosis-kernel"])
    error_message = "The first boot puts the long-term kernel on the server."
  }

  assert {
    condition     = strcontains(local.start_script, "kernel=$(/usr/local/sbin/siembiosis-kernel)") && endswith(local.start_script, "if [ \"$kernel\" != ready ]; then shutdown --reboot +1 'Restarting on the long-term kernel'; fi")
    error_message = "A server on another kernel restarts as the last thing the start script does, whatever the switches say."
  }
}

run "the_vm_is_built_with_its_scripts_and_no_secret" {
  command = plan

  assert {
    condition = startswith(local.cloud_init, "#cloud-config\n") && toset([for file in yamldecode(local.cloud_init).write_files : file.path]) == toset([
      "/etc/siembiosis/settings.json",
      "/etc/systemd/system/splunk.service",
      "/etc/tmpfiles.d/siembiosis.conf",
      "/usr/local/sbin/siembiosis",
      "/usr/local/sbin/siembiosis-certificate",
      "/usr/local/sbin/siembiosis-defender",
      "/usr/local/sbin/siembiosis-kernel",
    ])
    error_message = "Four scripts, Splunk's service, its events folder and the settings file."
  }

  assert {
    condition     = length(local.cloud_init) < 40000
    error_message = "Azure takes 64 KB of custom data, base64 included."
  }

  assert {
    condition = alltrue([
      for text in [var.splunk_image, "--publish 127.0.0.1:8000:8000", "--publish 127.0.0.1:8089:8089", "ConditionPathExists=/etc/siembiosis/splunk-terms-accepted", "--volume /var/siembiosis/events:/var/siembiosis/events"] :
      strcontains(local.cloud_init, text)
    ])
    error_message = "Splunk runs from the pinned image, listens on the VM alone, waits for its terms and writes its events where the agent looks."
  }

  assert {
    condition     = length(local.key_vault_name) <= 24 && length(local.storage_account_name) <= 24
    error_message = "Azure allows 24 characters for each of these names."
  }
}
