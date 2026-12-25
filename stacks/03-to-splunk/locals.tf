locals {
  env = terraform.workspace

  resource_group_name = "rg-${var.short}-${var.loc}-${local.env}-003"
  app_name            = "sp-${var.short}-${var.loc}-${local.env}-splunk"

  # Every Azure customer shares these two names, so each holds four letters worked out from the
  # subscription: the same on every run, and different for the next person.
  unique = join("", [for i in range(4) : substr("abcdefghijklmnop", parseint(substr(sha256(data.azurerm_client_config.current.subscription_id), i, 1), 16), 1)])

  namespace_name       = "evhns-${var.short}-${var.loc}-${local.env}-${local.unique}-003"
  storage_account_name = "sa${var.short}${var.loc}${local.env}${local.unique}003"

  # Defender and Sentinel each put every table in a hub of their own, and each record says which table
  # it came from. Two hubs, because a different add-on reads each.
  defender_hub   = "evh-defender"
  sentinel_hub   = "evh-sentinel"
  consumer_group = "cgrp-splunk"

  hubs = toset(concat([local.defender_hub], length(var.sentinel_tables) > 0 ? [local.sentinel_hub] : []))

  # The names 01-platform gives the workspace and its resource group.
  platform_rg_name = "rg-${var.short}-${var.loc}-${local.env}-001"
  workspace_name   = "log-${var.short}-${var.loc}-${local.env}-001"

  dns_link_name    = "pdnsvnl-${var.short}-${var.loc}-${local.env}-003"
  private_dns_zone = "privatelink.servicebus.windows.net"
}
