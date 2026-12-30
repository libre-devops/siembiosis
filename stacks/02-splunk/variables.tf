variable "accept_splunk_terms" {
  description = "Set to true to accept Splunk's General Terms (https://www.splunk.com/en_us/legal/splunk-general-terms.html) and start Splunk. Until then the VM is built and Splunk does not start on it."
  type        = bool
  default     = false
  nullable    = false
}

variable "address_space" {
  description = "Address space of the stack's own virtual network. It is split in two: the first half for the VM, the second for private endpoints."
  type        = string
  default     = "10.60.0.0/24"

  validation {
    condition     = can(cidrsubnet(var.address_space, 1, 1)) && try(tonumber(split("/", var.address_space)[1]) <= 27, false)
    error_message = "address_space must be an IPv4 range of /27 or larger, such as 10.60.0.0/24."
  }
}

variable "admin_ip_rules" {
  description = "Public IPv4 addresses that may reach the Key Vault and the storage account from outside the network: the machine running Terraform, which writes two secrets, and yours, to upload files. Empty closes both to the internet."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for a in var.admin_ip_rules : can(cidrnetmask("${a}/32"))])
    error_message = "Give plain IPv4 addresses, such as 203.0.113.7. A storage account refuses /32."
  }
}

variable "azure_monitor_agent_enabled" {
  description = "Put Azure Monitor Agent on the VM, to send on what Splunk writes to its events folder. The agent fetches the rule 04-to-sentinel makes for Splunk's events, which is known by its name, so apply that stack first."
  type        = bool
  default     = false
  nullable    = false
}

variable "bastion_address_space" {
  description = "A second address range for the virtual network, for the subnet a Bastion goes in. The subnet is empty, and costs nothing, until 06-splunk-addons is applied: that stack puts a Bastion there for as long as it takes to set Splunk's add-ons up."
  type        = string
  default     = "10.60.1.0/26"

  validation {
    condition     = can(cidrhost(var.bastion_address_space, 0)) && try(tonumber(split("/", var.bastion_address_space)[1]) <= 26, false)
    error_message = "bastion_address_space must be an IPv4 range of /26 or larger, such as 10.60.1.0/26: Azure asks that much of a Bastion's subnet."
  }
}

variable "cost_centre" {
  description = "Cost centre, for the tag module."
  type        = string
  default     = "soc"
}

variable "defender_enabled" {
  description = "Install Microsoft Defender for Endpoint on the VM and onboard it with the mdatp_onboard.json in the storage account's defender container. The VM's own events are then what the Defender stream carries."
  type        = bool
  default     = false
  nullable    = false
}

variable "defender_server_licence_enabled" {
  description = "With defender_enabled, turn on Defender for Servers Plan 1 for this VM alone. Microsoft charges for it by the hour. A server needs it: Microsoft 365 licences cover users' devices only. Set to false when the subscription already has a Defender for Servers plan."
  type        = bool
  default     = true
  nullable    = false
}

variable "deployed_branch" {
  description = "Branch this was deployed from, for the tag module."
  type        = string
  default     = "local"
}

variable "deployed_repo" {
  description = "Repository this was deployed from, for the tag module."
  type        = string
  default     = "siembiosis"
}

variable "loc" {
  description = "Short region code used in resource names."
  type        = string
  default     = "uks"
}

variable "location" {
  description = "Azure region for every resource in the stack."
  type        = string
  default     = "uksouth"
}

variable "owner" {
  description = "Owner, for the tag module."
  type        = string
  default     = "soc"
}

variable "short" {
  description = "Short prefix used in resource names, for the organisation or the project."
  type        = string
  default     = "sym"

  validation {
    condition     = can(regex("^[a-z0-9]{2,4}$", var.short))
    error_message = "short must be 2 to 4 lowercase letters or digits."
  }
}

variable "splunk_image" {
  description = "Splunk's container image, by digest. The Splunk Add-on for Microsoft Security needs a Splunk that runs Python 3.9 or 3.13, which 10.4 does."
  type        = string
  # renovate: datasource=docker depName=docker.io/splunk/splunk
  default = "docker.io/splunk/splunk:10.4.6@sha256:3d97c5bbe14248688d311dc2cef21a6a2bb859faf448421b0df2a0a214869982"

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.splunk_image))
    error_message = "Name the image by its digest, so that a rebuild runs the same one."
  }
}

variable "vm_size" {
  description = "Size of the VM. Splunk asks for 4 vCPUs and 8 GB or more. Pick one with a SCSI disk controller that your subscription has quota for."
  type        = string
  default     = "Standard_D4s_v5"
}
