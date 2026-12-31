output "bucket_name" {
  description = "Name of the bucket CloudTrail writes its log files to. Null without the pull route."
  value       = local.pull ? local.bucket_name : null
}

output "connector_name" {
  description = "Name of Microsoft Sentinel's data connector for the bucket. Null without the pull route."
  value       = local.pull ? local.connector_name : null
}

output "failed_queue_name" {
  description = "Name of the queue that keeps an event the function could not deliver. Null without the push route."
  value       = local.push ? local.failed_queue_name : null
}

output "findings_rule_name" {
  description = "Name of the data collection rule that shapes GuardDuty's findings. Null without the push route."
  value       = local.push ? local.findings_rule_name : null
}

output "function_name" {
  description = "Name of the function that sends GuardDuty's findings. Null without the push route."
  value       = local.push ? local.function_name : null
}

output "identity_name" {
  description = "Name of the managed identity the function signs in to Microsoft as. Null without the push route."
  value       = local.push ? local.identity_name : null
}

output "method" {
  description = "How AWS's logs reach Microsoft Sentinel here: both, pull or push."
  value       = var.aws_method
}

output "queue_name" {
  description = "Name of the queue Microsoft Sentinel reads, which holds a message for each new log file. Null without the pull route."
  value       = local.pull ? local.queue_name : null
}

output "resource_group_name" {
  description = "Name of the resource group this stack builds in, in Azure. Null without the push route."
  value       = local.push ? local.resource_group_name : null
}

output "sentinel_role_name" {
  description = "Name of the role Microsoft Sentinel works as in AWS. Null without the pull route."
  value       = local.pull ? local.sentinel_role_name : null
}

output "trail_name" {
  description = "Name of the trail that records the account's management events. Null without the pull route."
  value       = local.pull ? local.trail_name : null
}
