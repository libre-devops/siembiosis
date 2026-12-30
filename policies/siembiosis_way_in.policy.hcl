# SIEMbiosis's first boundary: Splunk's side opens every connection, so the network Splunk is in has a way
# out and no way in. In an HCP Terraform or Terraform Enterprise policy set these check every rule and
# network interface in a plan, whichever module or resource block it comes from. Rules written inside an
# azurerm_network_security_group are not checked.
policy {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 5.5.0, < 6.0.0"
    }
  }
}

resource_policy "azurerm_network_security_rule" "siembiosis_nothing_in_from_the_internet" {
  enforcement_level = "advisory"

  # Only rules that let traffic in.
  filter = attrs.direction == "Inbound" && attrs.access == "Allow"

  locals {
    # The provider gives null or an empty string for the form that is not used. core::compact drops both.
    sources = core::concat(
      core::compact([attrs.source_address_prefix]),
      attrs.source_address_prefixes != null ? core::tolist(attrs.source_address_prefixes) : [],
    )
    from_anywhere = core::anytrue([
      for source in local.sources : source == "*" || core::lower(source) == "internet" || core::endswith(source, "/0")
    ])
  }

  enforce {
    condition     = local.from_anywhere == false
    error_message = "Set source_address_prefix or source_address_prefixes to a network you know, on any port. Splunk pulls from Microsoft and pushes to Microsoft, so nothing on the internet has a reason to call in. Ignore this for a network that holds something other than Splunk."
  }
}

resource_policy "azurerm_network_interface" "siembiosis_no_public_address" {
  enforcement_level = "advisory"

  enforce {
    # The id of a public address made in the same plan is not known until it is applied, so a new one
    # is judged after the apply.
    condition     = core::alltrue([for configuration in attrs.ip_configuration : configuration.public_ip_address_id == null])
    error_message = "Leave public_ip_address_id out of ip_configuration, so that the server has no address on the internet. It reaches Microsoft through a NAT gateway or your proxy, and an administrator reaches it through a Bastion."
  }
}
