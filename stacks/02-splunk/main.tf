# A Splunk server to prove the routes against, in a network of its own. Nothing on the internet can
# reach it: the VM has no public address, and the security group lets in SSH from one subnet alone,
# which is kept for a Bastion and is empty until 06-splunk-addons puts one there for the length of an
# apply. It goes out through a NAT gateway, as a server on your own premises goes out through a proxy.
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

  resource_groups = [{ name = local.resource_group_name, location = var.location, tags = merge(module.tags.tags, { "hidden-title" = "siembiosis Splunk server" }) }]
}

# --- Network ---------------------------------------------------------------------------------------

module "network" {
  source  = "libre-devops/network/azurerm"
  version = "~> 5.2"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  vnet_name     = local.vnet_name
  address_space = [var.address_space, var.bastion_address_space]
  subnets = {
    (local.vm_subnet_name)        = { address_prefixes = [local.vm_subnet_prefix] }
    (local.endpoints_subnet_name) = { address_prefixes = [local.endpoints_subnet_prefix] }
    (local.bastion_subnet_name)   = { address_prefixes = [var.bastion_address_space] }
  }
}

# The module denies everything inbound. The first rule here lets the VM reach the private endpoints:
# 443 for the vault, storage and Event Hubs, and 5671 for Event Hubs' own protocol. The second lets a
# Bastion in the subnet kept for one reach the VM's SSH port, and nothing else does.
module "nsg" {
  source  = "libre-devops/nsg/azurerm"
  version = "~> 5.3"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  name = local.nsg_name

  security_rules = {
    AllowSplunkToPrivateEndpointsInbound = {
      priority                   = 200
      direction                  = "Inbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      description                = "The Splunk server to the private endpoints."
      source_port_range          = "*"
      destination_port_ranges    = ["443", "5671"]
      source_address_prefix      = local.vm_subnet_prefix
      destination_address_prefix = local.endpoints_subnet_prefix
    }
    AllowBastionSshInbound = {
      priority                   = 210
      direction                  = "Inbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      description                = "SSH from the Bastion subnet to the Splunk server."
      source_port_range          = "*"
      destination_port_range     = "22"
      source_address_prefix      = var.bastion_address_space
      destination_address_prefix = local.vm_subnet_prefix
    }
  }

  subnet_associations = {
    (local.vm_subnet_name)        = module.network.subnet_ids[local.vm_subnet_name]
    (local.endpoints_subnet_name) = module.network.subnet_ids[local.endpoints_subnet_name]
  }
}

module "public_ip" {
  source  = "libre-devops/public-ip/azurerm"
  version = "~> 5.2"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  public_ips = { (local.public_ip_name) = {} }
}

module "nat_gateway" {
  source  = "libre-devops/nat-gateway/azurerm"
  version = "~> 5.1"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  name                   = local.nat_gateway_name
  public_ip_associations = { (local.public_ip_name) = module.public_ip.public_ip_ids[local.public_ip_name] }
  subnet_associations    = { (local.vm_subnet_name) = module.network.subnet_ids[local.vm_subnet_name] }
}

# --- The password, and the files Splunk's licence keeps out of this repository ---------------------

module "key_vault" {
  source  = "libre-devops/keyvault/azurerm"
  version = "~> 5.2"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  key_vaults = {
    (local.key_vault_name) = {
      # A destroy frees the name, so the stack can be built again the same day.
      purge_protection_enabled      = false
      soft_delete_retention_days    = 7
      public_network_access_enabled = local.public_side_open
      network_acls                  = { bypass = "None", ip_rules = var.admin_ip_rules }
    }
  }
}

# You upload Splunk's add-ons and licence to the splunk container, and Defender's onboarding file to
# the defender container. The VM reads both as its own identity. The account takes no keys.
module "storage" {
  source  = "libre-devops/storage-account/azurerm"
  version = "~> 5.5"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  storage_accounts = {
    (local.storage_account_name) = {
      public_network_access_enabled = local.public_side_open
      network_rules                 = { bypass = ["None"], ip_rules = var.admin_ip_rules }
      containers                    = { splunk = {}, defender = {} }
    }
  }
}

module "private_dns_zones" {
  source  = "libre-devops/private-dns-zone/azurerm"
  version = "~> 5.2"

  resource_group_id = module.rg.ids[local.resource_group_name]
  tags              = module.tags.tags

  private_dns_zones  = { for zone in values(local.private_dns_zones) : zone => {} }
  default_vnet_links = { (local.dns_link_name) = { virtual_network_id = module.network.vnet_id } }
}

module "private_endpoints" {
  source  = "libre-devops/private-endpoint/azurerm"
  version = "~> 5.2"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  private_endpoints = {
    for subresource, target in {
      vault = module.key_vault.ids[local.key_vault_name]
      blob  = module.storage.ids[local.storage_account_name]
      } : subresource => {
      subnet_id = module.network.subnet_ids[local.endpoints_subnet_name]
      private_service_connection = {
        private_connection_resource_id = target
        subresource_names              = [subresource]
      }
      private_dns_zone_group = {
        private_dns_zone_ids = [module.private_dns_zones.private_dns_zone_ids[local.private_dns_zones[subresource]]]
      }
    }
  }
}

# --- Who may read and write them -------------------------------------------------------------------

# Whoever runs Terraform writes the two secrets and uploads the files. The VM reads the files and
# Splunk's password, and not the SSH key beside it.
module "roles" {
  source  = "libre-devops/role-assignment/azurerm"
  version = "~> 5.3"

  role_assignments = {
    deployer-vault = {
      scope         = module.key_vault.ids[local.key_vault_name]
      principal_ids = [data.azurerm_client_config.current.object_id]
      role_names    = ["Key Vault Secrets Officer"]
    }
    deployer-files = {
      scope         = module.storage.ids[local.storage_account_name]
      principal_ids = [data.azurerm_client_config.current.object_id]
      role_names    = ["Storage Blob Data Contributor"]
    }
  }
}

module "vm_roles" {
  source  = "libre-devops/role-assignment/azurerm"
  version = "~> 5.3"

  role_assignments = {
    password = {
      scope          = "${module.key_vault.ids[local.key_vault_name]}/secrets/${local.password_secret}"
      principal_ids  = [module.vm.identity_principal_ids[local.vm_name]]
      principal_type = "ServicePrincipal"
      role_names     = ["Key Vault Secrets User"]
    }
    files = {
      scope          = module.storage.ids[local.storage_account_name]
      principal_ids  = [module.vm.identity_principal_ids[local.vm_name]]
      principal_type = "ServicePrincipal"
      role_names     = ["Storage Blob Data Reader"]
    }
  }

  # The password's scope names the secret, so the secret has to exist.
  depends_on = [module.password]
}

# A new role takes a while to reach the vault, and both secrets are written in this same apply.
resource "time_sleep" "vault_role" {
  create_duration = "180s"
  depends_on      = [module.roles]
}

module "password" {
  source  = "libre-devops/keyvault-secret/azurerm"
  version = "~> 5.2"

  key_vault_id = module.key_vault.ids[local.key_vault_name]
  tags         = module.tags.tags

  # Letters and digits only, because it passes through an environment file and Splunk's own scripts.
  secrets = {
    (local.password_secret) = { generate = true, special = false, min_lower = 1, min_upper = 1, min_numeric = 1 }
  }

  depends_on = [time_sleep.vault_role]
}

# A Linux VM must have an SSH key. Nobody signs in with it, so it stays in the vault: whoever comes
# through a Bastion signs in as themselves, with Microsoft Entra ID.
module "ssh_key" {
  source  = "libre-devops/ssh-key/azurerm"
  version = "~> 5.1"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  key_vault_id = module.key_vault.ids[local.key_vault_name]
  ssh_keys     = { (local.ssh_key_name) = {} }

  depends_on = [time_sleep.vault_role]
}

# --- The server ------------------------------------------------------------------------------------

module "vm" {
  source  = "libre-devops/linux-vm/azurerm"
  version = "~> 5.4"

  resource_group_id = module.rg.ids[local.resource_group_name]
  location          = var.location
  tags              = merge(module.tags.tags, { "hidden-title" = "Splunk" })

  linux_virtual_machines = {
    (local.vm_name) = {
      size                = var.vm_size
      source_image_simple = "Ubuntu2404"
      admin_username      = "azureuser"
      admin_ssh_keys      = [{ public_key = module.ssh_key.public_keys_openssh[local.ssh_key_name] }]
      subnet_id           = module.network.subnet_ids[local.vm_subnet_name]
      os_disk             = { disk_size_gb = 64 }
      cloud_init          = local.cloud_init
      run_command         = { name = "siembiosis", script = local.start_script }
    }
  }

  # Azure Monitor Agent, told to fetch the one rule that reads the events folder, which 04-to-sentinel
  # makes. The module calls the input after the rule it makes when it is given none.
  vm_insights = var.azure_monitor_agent_enabled ? { data_collection_rule_id = local.events_rule_id } : null

  # The first boot installs Docker, so the way out has to be there, and the security group with it.
  depends_on = [module.nat_gateway, module.nsg]
}

# The server restarts once, a minute after it is built, onto the kernel Splunk needs. An extension that
# is being installed when it does is left half done, so the next one waits until the server is back.
resource "time_sleep" "restart" {
  create_duration = "180s"

  # A server that is built again restarts again.
  triggers = { vm = module.vm.ids[local.vm_name] }

  depends_on = [module.vm]
}

# Sign-in to the server with Microsoft Entra ID, for whoever holds Virtual Machine Administrator Login
# on it. Nobody holds it for long: 06-splunk-addons gives it to whoever applies that stack, and takes
# it away again when its role has run.
module "entra_login" {
  source  = "libre-devops/vm-entra-login/azurerm"
  version = "~> 5.0"

  tags                      = module.tags.tags
  linux_virtual_machine_ids = { (local.vm_name) = time_sleep.restart.triggers.vm }
}

# Defender for Servers Plan 1 on this VM alone, whatever the rest of the subscription has. The module's
# look at the subscription's own plan needs the VM's id before the VM exists, so it is off.
module "defender_server_licence" {
  source  = "libre-devops/defender-for-cloud-resources/azapi"
  version = "~> 4.1, >= 4.1.1"
  count   = var.defender_enabled && var.defender_server_licence_enabled ? 1 : 0

  resource_pricings                = { splunk = { resource_id = module.vm.ids[local.vm_name] } }
  subscription_plan_checks_enabled = false
}
