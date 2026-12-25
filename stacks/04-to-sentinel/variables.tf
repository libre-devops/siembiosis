variable "cost_centre" {
  description = "Cost centre, for the tag module."
  type        = string
  default     = "soc"
}

variable "default_severity" {
  description = "Severity of an incident whose Splunk alert says nothing about its own."
  type        = string
  default     = "Medium"
  nullable    = false

  validation {
    condition     = contains(["Informational", "Low", "Medium", "High"], var.default_severity)
    error_message = "default_severity must be Informational, Low, Medium or High."
  }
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

variable "splunk_events_first_year" {
  description = "The first of the five years of folders the agent reads. An event goes in the folder of its own date, so an older one than this is not sent."
  type        = number
  default     = 2026
  nullable    = false

  validation {
    condition     = var.splunk_events_first_year >= 2026 && floor(var.splunk_events_first_year) == var.splunk_events_first_year
    error_message = "splunk_events_first_year is a year, 2026 or later."
  }
}

variable "splunk_events_folder" {
  description = "The folder on the Splunk server that Splunk writes events to, as a full path. On Windows, something like C:\\siembiosis\\events."
  type        = string
  default     = "/var/siembiosis/events"
  nullable    = false

  validation {
    condition     = can(regex("^(/|[A-Za-z]:\\\\)[^*]*[^*/\\\\]$", var.splunk_events_folder))
    error_message = "splunk_events_folder must be a full path with no wildcard and nothing after the last folder's name."
  }
}

variable "splunk_ip_addresses" {
  description = "The public addresses Splunk's search heads call from, each an IPv4 address or a range such as 203.0.113.0/28. For the server 02-splunk builds, use that stack's egress_ip_address output. With an empty list (the default) Splunk cannot call."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for a in var.splunk_ip_addresses : can(regex("^[0-9.]+(/[0-9]+)?$", a)) && can(cidrhost(strcontains(a, "/") ? a : "${a}/32", 0))])
    error_message = "Each of splunk_ip_addresses must be an IPv4 address or an IPv4 range such as 203.0.113.0/28."
  }

  validation {
    condition     = alltrue([for a in var.splunk_ip_addresses : !strcontains(a, "/") || try(tonumber(split("/", a)[1]) >= 16, true)])
    error_message = "A range wider than /16 is refused: the address list is what stops anybody else using the webhook's address if it leaks."
  }
}

variable "splunk_server_ids" {
  description = "Resource ids of the servers whose events folder Azure Monitor Agent reads, by a short name of your own: Azure Arc machines, or Azure VMs. Each needs the agent on it already."
  type        = map(string)
  default     = {}
  nullable    = false

  validation {
    condition     = alltrue([for id in values(var.splunk_server_ids) : can(regex("(?i)^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/(Microsoft\\.HybridCompute/machines|Microsoft\\.Compute/virtualMachines)/[^/]+$", id))])
    error_message = "Each of splunk_server_ids must be the resource id of an Azure Arc machine or an Azure VM."
  }
}

variable "vector_identity" {
  description = "The app registration Vector signs in as, for a server without Azure Arc: the client id of the application and the object id of its service principal. The splunk_identity output of 03-to-splunk is the one Splunk already has a certificate for. certificate is where the server keeps that certificate, with its private key, as a PFX file."
  type = object({
    client_id   = string
    object_id   = string
    certificate = optional(string, "/etc/vector/siembiosis.pfx")
  })
  default = null
}
