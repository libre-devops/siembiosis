output "action_group_id" {
  description = "Resource id of the action group every alert notifies."
  value       = module.action_group.ids[local.action_group_name]
}

output "alert_rules" {
  description = "The alert rules this stack made, by what each one says when it fires."
  value       = { for name, rule in local.alert_rules : rule.display_name => name }
}

output "resource_group_name" {
  description = "Name of the resource group this stack builds in."
  value       = module.rg.names[local.resource_group_name]
}
