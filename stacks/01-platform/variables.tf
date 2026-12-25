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

variable "workspace_daily_quota_gb" {
  description = "Daily ingestion cap of the Microsoft Sentinel workspace, in GB. Null (the default) sets no cap. A cap stops ingestion for the rest of the day once reached, security data included, so use it only to bound the cost of a test estate."
  type        = number
  default     = null
}

variable "workspace_retention_days" {
  description = "Interactive retention, in days, of the Microsoft Sentinel workspace. Microsoft Sentinel includes 90 days at no extra charge."
  type        = number
  default     = 90
}
