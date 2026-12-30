locals {
  env = terraform.workspace

  resource_group_name = "rg-${var.short}-${var.loc}-${local.env}-003"
  app_name            = "sp-${var.short}-${var.loc}-${local.env}-splunk"

  # Every Azure customer shares these two names, so each holds four letters worked out from the
  # subscription: the same on every run, and different for the next person.
  unique = join("", [for i in range(4) : substr("abcdefghijklmnop", parseint(substr(sha256(data.azurerm_client_config.current.subscription_id), i, 1), 16), 1)])

  namespace_name       = "evhns-${var.short}-${var.loc}-${local.env}-${local.unique}-003"
  storage_account_name = "sa${var.short}${var.loc}${local.env}${local.unique}003"

  # The certificates Splunk may sign in with. Each has a place of its own and never moves to the other,
  # so adding one or taking one away leaves the other as it is.
  splunk_certificates = merge(
    var.splunk_certificate == null ? {} : { splunk = { value = var.splunk_certificate } },
    var.splunk_second_certificate == null ? {} : { second = { value = var.splunk_second_certificate } },
  )

  # Defender and Sentinel each put every table in a hub of their own, and each record says which table
  # it came from. Two hubs, because a different add-on reads each.
  defender_hub   = "evh-defender"
  sentinel_hub   = "evh-sentinel"
  consumer_group = "cgrp-splunk"

  hubs = toset(concat([local.defender_hub], length(var.sentinel_tables) > 0 ? [local.sentinel_hub] : []))

  # The names 01-platform gives the workspace and its resource group.
  platform_rg_name = "rg-${var.short}-${var.loc}-${local.env}-001"
  workspace_name   = "log-${var.short}-${var.loc}-${local.env}-001"

  # The names 02-splunk gives its network, and the subnet it keeps for private endpoints.
  test_server_rg_name     = "rg-${var.short}-${var.loc}-${local.env}-002"
  test_server_vnet_name   = "vnet-${var.short}-${var.loc}-${local.env}-002"
  test_server_subnet_name = "snet-pep-${local.test_server_vnet_name}"

  # Where Splunk's private endpoint goes: the network you name, or the one 02-splunk built.
  private_endpoint = var.test_server_enabled ? {
    subnet_id           = data.azurerm_subnet.test_server[0].id
    virtual_network_id  = data.azurerm_virtual_network.test_server[0].id
    private_dns_zone_id = tostring(null)
  } : var.private_endpoint

  dns_link_name    = "pdnsvnl-${var.short}-${var.loc}-${local.env}-003"
  private_dns_zone = "privatelink.servicebus.windows.net"
}
