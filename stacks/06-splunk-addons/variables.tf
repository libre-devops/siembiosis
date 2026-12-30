variable "cost_centre" {
  description = "Cost centre, for the tag module."
  type        = string
  default     = "soc"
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
  description = "Azure region of the test server's network, which is where the Bastion goes while it is there."
  type        = string
  default     = "uksouth"
}

variable "owner" {
  description = "Owner, for the tag module."
  type        = string
  default     = "soc"
}

variable "sentinel_tables" {
  description = "The tables 03-to-splunk sends to Splunk. With none there is no hub for Microsoft Sentinel's tables, and no input is made for one."
  type        = set(string)
  default     = []
  nullable    = false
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

variable "splunk_incidents_interval" {
  description = "Seconds between the test server's collections of Defender XDR incidents from Microsoft Graph."
  type        = number
  default     = 60
  nullable    = false

  validation {
    condition     = var.splunk_incidents_interval >= 30 && floor(var.splunk_incidents_interval) == var.splunk_incidents_interval
    error_message = "Give a whole number of seconds, 30 or more."
  }
}

variable "splunk_index" {
  description = "The Splunk index the add-ons write to. It has to exist: main does."
  type        = string
  default     = "main"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9_-]*$", var.splunk_index))
    error_message = "An index name is lowercase letters, digits, underscores and hyphens, and starts with a letter or digit."
  }
}

variable "test_server_enabled" {
  description = "Set to true when 02-splunk is applied in this environment. Every apply of this stack then sets up the add-ons on its server, through a Bastion that is there only while the apply runs. False, and the stack does nothing."
  type        = bool
  default     = false
  nullable    = false
}
