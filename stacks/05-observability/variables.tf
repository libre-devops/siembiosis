variable "alert_certificate_expiry_enabled" {
  description = "Run the alert \"Splunk's certificate is about to expire\": a certificate in splunk_certificate or splunk_second_certificate has certificate_expiry_warning_days or fewer left, or has expired. It emails once a day until that certificate is retired. With neither, the rule is not made."
  type        = bool
  default     = true
  nullable    = false
}

variable "alert_email_addresses" {
  description = "Email addresses the action group notifies of every alert. Empty by default, which leaves the action group with no receiver: the alerts still fire, and show only in the Azure portal (Monitor, Alerts). Keep the addresses with `ldo-siem set alert_email_addresses`, never in the repository."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for a in var.alert_email_addresses : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", a))])
    error_message = "Every entry in alert_email_addresses must be an email address."
  }

  validation {
    condition     = length(distinct([for a in var.alert_email_addresses : lower(a)])) == length(var.alert_email_addresses)
    error_message = "alert_email_addresses must not list the same address twice."
  }
}

variable "alert_evaluation_frequency" {
  description = "How often each alert rule runs its query, as an ISO 8601 duration. Each enabled rule is billed by the month at a price this sets, so a faster check costs more. The certificate's rule runs once a day whatever this says."
  type        = string
  default     = "PT15M"
  nullable    = false

  validation {
    condition     = contains(["PT5M", "PT10M", "PT15M", "PT30M", "PT1H"], var.alert_evaluation_frequency)
    error_message = "alert_evaluation_frequency must be one of PT5M, PT10M, PT15M, PT30M or PT1H."
  }
}

variable "alert_events_stopped_enabled" {
  description = "Run the alert \"A Splunk server has stopped sending events\": a server that sent events to SplunkEvents_CL within the last two days has sent none for events_quiet_hours."
  type        = bool
  default     = true
  nullable    = false
}

variable "alert_hubs_empty_enabled" {
  description = "Run the alert \"Nothing is reaching the event hubs\": events reached the hubs 03-to-splunk made within the last two days and none has for hubs_quiet_hours. Set it and alert_hubs_unread_enabled to false where 03-to-splunk is not applied: with either on, the stack looks for that stack's namespace and sends its metrics to the workspace."
  type        = bool
  default     = true
  nullable    = false
}

variable "alert_hubs_unread_enabled" {
  description = "Run the alert \"Splunk has stopped reading the event hubs\": events have reached the hubs 03-to-splunk made and nothing has read any for hubs_quiet_hours. Set it and alert_hubs_empty_enabled to false where 03-to-splunk is not applied."
  type        = bool
  default     = true
  nullable    = false
}

variable "alert_rows_refused_enabled" {
  description = "Run the alert \"Azure refused what Splunk sent\": a data collection rule could not write an alert or an event, and logged why."
  type        = bool
  default     = true
  nullable    = false
}

variable "alert_sign_in_failed_enabled" {
  description = "Run the alert \"Splunk could not sign in to Microsoft\": Microsoft Entra ID refused a sign-in by the app registration 03-to-splunk made. It needs Microsoft Entra ID's service principal sign-in logs in the workspace, and stays quiet without them."
  type        = bool
  default     = true
  nullable    = false
}

variable "alert_sign_in_stopped_enabled" {
  description = "Run the alert \"Splunk has stopped signing in to Microsoft\": the app registration 03-to-splunk made signed in within the last two days and has not for sign_in_quiet_hours. It needs Microsoft Entra ID's service principal sign-in logs in the workspace, and stays quiet without them."
  type        = bool
  default     = true
  nullable    = false
}

variable "alert_workspace_down_enabled" {
  description = "Run the activity log alert \"The Sentinel workspace is down\": Azure Resource Health reports it unavailable or degraded through Azure's doing. The other alerts read the workspace, so none of them can say this. It costs nothing."
  type        = bool
  default     = true
  nullable    = false
}

variable "certificate_expiry_warning_days" {
  description = "How many days before one of Splunk's certificates expires the alert starts. Long enough for whoever runs Splunk to make a new one, for you to add it, and for Splunk to change over."
  type        = number
  default     = 30
  nullable    = false

  validation {
    condition     = floor(var.certificate_expiry_warning_days) == var.certificate_expiry_warning_days && var.certificate_expiry_warning_days >= 1 && var.certificate_expiry_warning_days <= 365
    error_message = "certificate_expiry_warning_days must be a whole number of days, from 1 to 365."
  }
}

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

variable "direction" {
  description = "Which way data moves, as Splunk sees it: pull for Microsoft to Splunk alone, push for Splunk to Microsoft Sentinel alone, or both. The alerts about the direction left out are kept and do not run, and with push the namespace 03-to-splunk makes is not looked for. ldo-siem reads it too, and plans and applies only the stacks the direction needs."
  type        = string
  default     = "both"
  nullable    = false

  validation {
    condition     = contains(["both", "pull", "push"], var.direction)
    error_message = "direction must be both, pull or push."
  }
}

variable "events_quiet_hours" {
  description = "How many hours a Splunk server may send no events before the alert fires. Set it above the longest quiet spell the sourcetypes you send normally have. The rule reads two days, so it must be under 48."
  type        = number
  default     = 6
  nullable    = false

  validation {
    condition     = floor(var.events_quiet_hours) == var.events_quiet_hours && var.events_quiet_hours >= 1 && var.events_quiet_hours <= 47
    error_message = "events_quiet_hours must be a whole number of hours, from 1 to 47."
  }
}

variable "hubs_quiet_hours" {
  description = "How many hours the event hubs may go unread, or receive nothing, before an alert fires. Keep it well under event_hub_retention_days in 03-to-splunk, which is how long a hub holds what Splunk has not read. The rules read two days, so it must be under 48."
  type        = number
  default     = 6
  nullable    = false

  validation {
    condition     = floor(var.hubs_quiet_hours) == var.hubs_quiet_hours && var.hubs_quiet_hours >= 2 && var.hubs_quiet_hours <= 47
    error_message = "hubs_quiet_hours must be a whole number of hours, from 2 to 47."
  }
}

variable "loc" {
  description = "Short region code used in resource names."
  type        = string
  default     = "uks"
}

variable "location" {
  description = "Azure region for every resource in the stack. It has to be the workspace's."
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

variable "sign_in_quiet_hours" {
  description = "How many hours Splunk's app registration may go without signing in to something before the alert fires. Microsoft Entra ID's tokens last up to a day, so a healthy add-on can be quiet that long. The rule reads two days, so it must be under 48."
  type        = number
  default     = 30
  nullable    = false

  validation {
    condition     = floor(var.sign_in_quiet_hours) == var.sign_in_quiet_hours && var.sign_in_quiet_hours >= 2 && var.sign_in_quiet_hours <= 47
    error_message = "sign_in_quiet_hours must be a whole number of hours, from 2 to 47."
  }
}

variable "splunk_certificate" {
  description = "The public certificate Splunk signs in with, as PEM text: the same setting 03-to-splunk takes, so one kept value serves both. The stack reads the day it expires and nothing else. With this and splunk_second_certificate both null, no certificate is watched."
  type        = string
  default     = null

  validation {
    condition     = var.splunk_certificate == null || (can(regex("-----BEGIN CERTIFICATE-----", var.splunk_certificate)) && !can(regex("PRIVATE KEY", var.splunk_certificate)))
    error_message = "splunk_certificate is the public certificate alone, in PEM. The private key stays with Splunk."
  }
}

variable "splunk_second_certificate" {
  description = "The second public certificate 03-to-splunk holds for Splunk, as PEM text. It is watched as well: a certificate Splunk has not changed from yet still stops Splunk the day it expires."
  type        = string
  default     = null

  validation {
    condition     = var.splunk_second_certificate == null || (can(regex("-----BEGIN CERTIFICATE-----", var.splunk_second_certificate)) && !can(regex("PRIVATE KEY", var.splunk_second_certificate)))
    error_message = "splunk_second_certificate is the public certificate alone, in PEM. The private key stays with Splunk."
  }
}
