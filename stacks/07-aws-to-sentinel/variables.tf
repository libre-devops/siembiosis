variable "aws_keep_log_files_on_destroy" {
  description = "Keep CloudTrail's log files when the stack is destroyed. The destroy then stops at a bucket that is not empty, and the files are yours to move or delete. Left false, a destroy empties the bucket: Microsoft Sentinel has what it read, and the bucket module warns at every plan that this is so."
  type        = bool
  default     = false
  nullable    = false
}

variable "aws_loc" {
  description = "Short code for the AWS Region, used in the names of what is built in AWS."
  type        = string
  default     = "euw2"

  validation {
    condition     = can(regex("^[a-z0-9]{2,6}$", var.aws_loc))
    error_message = "aws_loc must be 2 to 6 lowercase letters or digits."
  }
}

variable "aws_log_file_days" {
  description = "How many days a CloudTrail log file is kept in the bucket. The bucket is only where a file waits for Microsoft Sentinel, which has usually read it within minutes, so this is how long a file can wait out a connector that has stopped."
  type        = number
  default     = 30
  nullable    = false

  validation {
    condition     = floor(var.aws_log_file_days) == var.aws_log_file_days && var.aws_log_file_days >= 1 && var.aws_log_file_days <= 3650
    error_message = "aws_log_file_days must be a whole number of days, from 1 to 3650."
  }
}

variable "aws_method" {
  description = "How AWS's logs reach Microsoft Sentinel: pull has Sentinel's own connector fetch CloudTrail's log files from a bucket, push has a function in AWS send GuardDuty's findings as they are raised, and both builds the two."
  type        = string
  default     = "both"
  nullable    = false

  validation {
    condition     = contains(["both", "pull", "push"], var.aws_method)
    error_message = "aws_method must be both, pull or push."
  }
}

variable "aws_microsoft_provider_exists" {
  description = "Set true where the AWS account already trusts Microsoft's identity provider for Sentinel and Defender for Cloud, which an account can hold only once. The stack then reads it and makes none. Microsoft Sentinel's audience, api://1462b192-27f7-4cb9-8523-0f4ecb54b47e, has to be among that provider's audiences."
  type        = bool
  default     = false
  nullable    = false
}

variable "aws_region" {
  description = "AWS Region the bucket, the queues, the function and the rule are built in. The trail records every Region. GuardDuty reports to the Region a finding is raised in, so the rule sees this Region's findings."
  type        = string
  default     = "eu-west-2"

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.aws_region))
    error_message = "aws_region must be the name of an AWS Region, such as eu-west-2."
  }
}

variable "cost_centre" {
  description = "Cost centre, for the tag modules."
  type        = string
  default     = "soc"
}

variable "deployed_branch" {
  description = "Branch this was deployed from, for the tag modules."
  type        = string
  default     = "local"
}

variable "deployed_repo" {
  description = "Repository this was deployed from, for the tag modules."
  type        = string
  default     = "siembiosis"
}

variable "loc" {
  description = "Short region code used in the names of what is built in Azure."
  type        = string
  default     = "uks"
}

variable "location" {
  description = "Azure region for what is built in Azure. It has to be the workspace's."
  type        = string
  default     = "uksouth"
}

variable "owner" {
  description = "Owner, for the tag modules."
  type        = string
  default     = "soc"
}

variable "short" {
  description = "Short prefix used in resource names in both clouds, for the organisation or the project."
  type        = string
  default     = "sym"

  validation {
    condition     = can(regex("^[a-z0-9]{2,4}$", var.short))
    error_message = "short must be 2 to 4 lowercase letters or digits."
  }
}
