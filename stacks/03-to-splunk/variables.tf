variable "cost_centre" {
  description = "Cost centre, for the tag module."
  type        = string
  default     = "soc"
}

variable "defender_storage_enabled" {
  description = "Also build a storage account for Defender to stream to. Use it when Defender cannot reach an event hub that is closed to the internet: a storage account can let Microsoft's trusted services in and nobody else."
  type        = bool
  default     = false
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

variable "event_hub_keys_enabled" {
  description = "Let the Event Hubs namespace take its shared access keys as well as Microsoft Entra ID sign-ins. Splunk never needs them."
  type        = bool
  default     = false
  nullable    = false
}

variable "event_hub_public_network_access_enabled" {
  description = "Let the Event Hubs namespace be reached from the internet, by whoever signs in with a role on it. When false, only private endpoints and Microsoft's trusted services get through."
  type        = bool
  default     = true
  nullable    = false
}

variable "event_hub_retention_days" {
  description = "How many days each hub keeps an event, which is how long Splunk can be down without losing one. 7, the default, is the most the Standard tier keeps, and costs no more than 1."
  type        = number
  default     = 7
  nullable    = false

  validation {
    condition     = contains(range(1, 8), var.event_hub_retention_days)
    error_message = "event_hub_retention_days must be 1 to 7."
  }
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

variable "private_endpoint" {
  description = "Give Splunk a private endpoint to the event hub: the subnet to put it in, and the virtual network that resolves its name. For the server 02-splunk builds, set test_server_enabled instead. Set private_dns_zone_id when your network team already keeps a privatelink.servicebus.windows.net zone, and the stack makes none. Null (the default) makes no private endpoint."
  type = object({
    subnet_id           = string
    virtual_network_id  = optional(string)
    private_dns_zone_id = optional(string)
  })
  default = null

  validation {
    condition     = var.private_endpoint == null || try(var.private_endpoint.virtual_network_id != null || var.private_endpoint.private_dns_zone_id != null, false)
    error_message = "Set virtual_network_id, or private_dns_zone_id when you already keep the zone: without one of them the hub's name does not resolve to the private endpoint."
  }
}

variable "sentinel_tables" {
  description = "Tables of the Microsoft Sentinel workspace to send to Splunk, such as SigninLogs and AuditLogs. None by default. 01-platform has to be there first, in the same region."
  type        = set(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for t in var.sentinel_tables : !startswith(lower(t), "splunk")])
    error_message = "A table Splunk writes to is never sent back to Splunk: the same event would go round for ever, and both sides would charge for it."
  }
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

variable "splunk_certificate" {
  description = "The public certificate Splunk signs in with, as PEM text. Whoever runs Splunk makes the pair and keeps the private key. With this and splunk_second_certificate both null the app registration has none, so nothing can sign in as it. `ldo-siem certificate rotate` keeps it for you."
  type        = string
  default     = null

  validation {
    condition     = var.splunk_certificate == null || (can(regex("-----BEGIN CERTIFICATE-----", var.splunk_certificate)) && !can(regex("PRIVATE KEY", var.splunk_certificate)))
    error_message = "splunk_certificate is the public certificate alone, in PEM. The private key stays with Splunk."
  }
}

variable "splunk_second_certificate" {
  description = "A second public certificate for Splunk, held beside splunk_certificate, as PEM text. Splunk can sign in with either, so it changes from an old certificate to a new one when it suits and loses nothing in between. Neither comes first: `ldo-siem certificate rotate` puts a new certificate in whichever of the two is empty, and `ldo-siem certificate retire` empties the one that expires sooner."
  type        = string
  default     = null

  validation {
    condition     = var.splunk_second_certificate == null || (can(regex("-----BEGIN CERTIFICATE-----", var.splunk_second_certificate)) && !can(regex("PRIVATE KEY", var.splunk_second_certificate)))
    error_message = "splunk_second_certificate is the public certificate alone, in PEM. The private key stays with Splunk."
  }

  validation {
    condition     = var.splunk_second_certificate == null || var.splunk_certificate == null || trimspace(var.splunk_second_certificate) != trimspace(var.splunk_certificate)
    error_message = "splunk_second_certificate is the same certificate as splunk_certificate. Give each once."
  }
}

variable "test_server_enabled" {
  description = "Set to true when 02-splunk is applied in this environment. Its server then gets a private endpoint to the event hubs, in the subnet that stack keeps for them, which is found by name. Leave private_endpoint unset."
  type        = bool
  default     = false
  nullable    = false

  validation {
    condition     = !(var.test_server_enabled && var.private_endpoint != null)
    error_message = "Set test_server_enabled or private_endpoint, not both: the stack makes one private endpoint."
  }
}
