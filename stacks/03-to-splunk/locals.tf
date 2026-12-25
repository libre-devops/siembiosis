locals {
  env = terraform.workspace

  resource_group_name = "rg-${var.short}-${var.loc}-${local.env}-003"
  app_name            = "sp-${var.short}-${var.loc}-${local.env}-splunk"

  # Every Azure customer shares these two names, so each ends in a few characters worked out from the
  # subscription: the same on every run, and different for the next person.
  unique               = substr(sha256(data.azurerm_client_config.current.subscription_id), 0, 5)
  namespace_name       = "evhns-${var.short}-${var.loc}-${local.env}-${local.unique}"
  storage_account_name = "sa${var.short}${var.loc}${local.env}def${local.unique}"

  # Defender puts every table it streams in the one hub, and says which table each record came from.
  defender_hub   = "defender"
  consumer_group = "splunk"

  private_dns_zone = "privatelink.servicebus.windows.net"
}
