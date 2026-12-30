policytest {
  targets = ["siembiosis_way_in.policy.hcl"]
}

# What 02-splunk builds: SSH from the subnet kept for a Bastion, and from nowhere else.
resource "azurerm_network_security_rule" "ssh_from_the_bastion_subnet" {
  attrs = {
    direction               = "Inbound"
    access                  = "Allow"
    source_address_prefix   = "10.60.1.0/26"
    source_address_prefixes = null
  }
}

resource "azurerm_network_security_rule" "in_from_two_networks_you_know" {
  attrs = {
    direction               = "Inbound"
    access                  = "Allow"
    source_address_prefix   = null
    source_address_prefixes = ["10.60.0.0/24", "192.168.10.0/24"]
  }
}

# Splunk calls out to Microsoft, so a rule that lets everything out is not this policy's business.
resource "azurerm_network_security_rule" "out_to_anywhere" {
  attrs = {
    direction               = "Outbound"
    access                  = "Allow"
    source_address_prefix   = "*"
    source_address_prefixes = null
  }
}

resource "azurerm_network_security_rule" "everything_else_refused" {
  attrs = {
    direction               = "Inbound"
    access                  = "Deny"
    source_address_prefix   = "*"
    source_address_prefixes = null
  }
}

resource "azurerm_network_security_rule" "in_from_the_internet" {
  expect_failure = true
  attrs = {
    direction               = "Inbound"
    access                  = "Allow"
    source_address_prefix   = "Internet"
    source_address_prefixes = null
  }
}

resource "azurerm_network_security_rule" "in_from_any_address" {
  expect_failure = true
  attrs = {
    direction               = "Inbound"
    access                  = "Allow"
    source_address_prefix   = "*"
    source_address_prefixes = null
  }
}

# One network in the list is every address there is.
resource "azurerm_network_security_rule" "in_from_every_network_in_a_list" {
  expect_failure = true
  attrs = {
    direction               = "Inbound"
    access                  = "Allow"
    source_address_prefix   = null
    source_address_prefixes = ["10.60.0.0/24", "0.0.0.0/0"]
  }
}

# What 02-splunk builds: the server has a private address and no other.
resource "azurerm_network_interface" "private_address_alone" {
  attrs = {
    ip_configuration = [{ public_ip_address_id = null }]
  }
}

resource "azurerm_network_interface" "with_a_public_address" {
  expect_failure = true
  attrs = {
    ip_configuration = [{ public_ip_address_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-example/providers/Microsoft.Network/publicIPAddresses/pip-example" }]
  }
}

# The second configuration is the one with the address.
resource "azurerm_network_interface" "with_a_public_address_on_its_second_configuration" {
  expect_failure = true
  attrs = {
    ip_configuration = [
      { public_ip_address_id = null },
      { public_ip_address_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-example/providers/Microsoft.Network/publicIPAddresses/pip-example" },
    ]
  }
}
