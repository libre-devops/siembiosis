# What Splunk reads from Microsoft, and the one identity it reads it with.
data "azurerm_client_config" "current" {}

module "tags" {
  source  = "libre-devops/tags/azurerm"
  version = "~> 4.0"

  cost_centre     = var.cost_centre
  owner           = var.owner
  deployed_branch = var.deployed_branch
  deployed_repo   = var.deployed_repo
  additional_tags = { Application = "siembiosis" }

  # LastUpdated changes on every plan; left on, every apply would update every resource's tags.
  include_timestamp_tags = false
}

module "rg" {
  source  = "libre-devops/rg/azurerm"
  version = "~> 5.0"

  resource_groups = [{ name = local.resource_group_name, location = var.location, tags = merge(module.tags.tags, { "hidden-title" = "siembiosis to Splunk" }) }]
}

# The identity Splunk's add-ons sign in as. SecurityIncident.Read.All reads incidents and their alerts
# through Microsoft Graph. Its certificate is all it can sign in with.
module "splunk_app" {
  source  = "libre-devops/service-principal/azuread"
  version = "~> 4.3"

  service_principals = {
    (local.app_name) = {
      notes                             = "Splunk reads Microsoft Defender XDR and Microsoft Sentinel with this. Managed by Terraform: libre-devops/siembiosis."
      microsoft_graph_application_roles = ["SecurityIncident.Read.All"]
      client_certificates               = var.splunk_certificate == null ? {} : { splunk = { value = var.splunk_certificate } }
    }
  }
}

# Pinned to the GitHub tag: the Terraform Registry cannot publish this module at present.
module "event_hubs" {
  source = "git::https://github.com/libre-devops/terraform-azurerm-event-hubs.git?ref=5.2.1"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  namespaces = {
    (local.namespace_name) = {
      local_authentication_enabled  = var.event_hub_keys_enabled
      public_network_access_enabled = var.event_hub_public_network_access_enabled

      # Trusted services stay allowed when the public side is shut. Azure Monitor is one of them, and
      # sends the Sentinel tables; Defender is not on the list. With the public side shut the default
      # action has nothing left to decide, and the provider takes Deny only with a list of addresses.
      network_rulesets = {
        default_action                 = "Allow"
        public_network_access_enabled  = var.event_hub_public_network_access_enabled
        trusted_service_access_enabled = true
      }

      # Each hub keeps what it is sent for this long, so Splunk can be down that long and lose nothing.
      hubs = {
        for hub in local.hubs : hub => {
          message_retention = var.event_hub_retention_days
          consumer_groups   = { (local.consumer_group) = {} }
        }
      }
    }
  }
}

module "splunk_reads_the_hubs" {
  source  = "libre-devops/role-assignment/azurerm"
  version = "~> 5.3"

  role_assignments = {
    for hub in local.hubs : hub => {
      scope          = module.event_hubs.hub_ids["${local.namespace_name}/${hub}"]
      principal_ids  = [module.splunk_app.service_principal_object_ids[local.app_name]]
      principal_type = "ServicePrincipal"
      role_names     = ["Azure Event Hubs Data Receiver"]
    }
  }
}

# Sentinel's tables leave the workspace as they arrive in it. Nothing older is sent.
module "sentinel_export" {
  source  = "libre-devops/log-analytics-data-export/azurerm"
  version = "~> 5.1"
  count   = length(var.sentinel_tables) > 0 ? 1 : 0

  workspace_id = data.azurerm_log_analytics_workspace.sentinel[0].id

  data_export_rules = {
    to-splunk = {
      destination_resource_id = module.event_hubs.hub_ids["${local.namespace_name}/${local.sentinel_hub}"]
      table_names             = var.sentinel_tables
    }
  }
}

# --- Splunk reaches the hub without the internet ---------------------------------------------------

module "private_dns_zone" {
  source  = "libre-devops/private-dns-zone/azurerm"
  version = "~> 5.2"
  count   = local.private_endpoint != null && try(local.private_endpoint.private_dns_zone_id, null) == null ? 1 : 0

  resource_group_id = module.rg.ids[local.resource_group_name]
  tags              = module.tags.tags

  private_dns_zones  = { (local.private_dns_zone) = {} }
  default_vnet_links = { (local.dns_link_name) = { virtual_network_id = local.private_endpoint.virtual_network_id } }
}

module "private_endpoint" {
  source  = "libre-devops/private-endpoint/azurerm"
  version = "~> 5.2"
  count   = local.private_endpoint == null ? 0 : 1

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  private_endpoints = {
    event-hub = {
      subnet_id = local.private_endpoint.subnet_id
      private_service_connection = {
        private_connection_resource_id = module.event_hubs.namespace_ids[local.namespace_name]
        subresource_names              = ["namespace"]
      }
      private_dns_zone_group = {
        private_dns_zone_ids = [coalesce(local.private_endpoint.private_dns_zone_id, one(module.private_dns_zone[*].private_dns_zone_ids[local.private_dns_zone]))]
      }
    }
  }
}

# --- The other way for Defender's stream -----------------------------------------------------------

module "defender_storage" {
  source  = "libre-devops/storage-account/azurerm"
  version = "~> 5.5"
  count   = var.defender_storage_enabled ? 1 : 0

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  # The module's own defaults: every address refused, Microsoft's trusted services let in, no keys.
  storage_accounts = { (local.storage_account_name) = {} }
}

module "splunk_reads_the_storage" {
  source  = "libre-devops/role-assignment/azurerm"
  version = "~> 5.3"
  count   = var.defender_storage_enabled ? 1 : 0

  role_assignments = {
    defender = {
      scope          = module.defender_storage[0].ids[local.storage_account_name]
      principal_ids  = [module.splunk_app.service_principal_object_ids[local.app_name]]
      principal_type = "ServicePrincipal"
      role_names     = ["Storage Blob Data Reader"]
    }
  }
}
