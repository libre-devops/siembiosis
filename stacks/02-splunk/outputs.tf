output "bastion_subnet_id" {
  description = "The subnet kept for a Bastion. 06-splunk-addons finds it by name, and puts one there while it runs."
  value       = module.network.subnet_ids[local.bastion_subnet_name]
}

output "egress_ip_address" {
  description = "The public address the VM's traffic leaves from, for anything that keeps an allow list. 04-to-sentinel finds it by name when its test_server_enabled is true."
  value       = module.public_ip.public_ip_addresses[local.public_ip_name]
}

output "private_endpoint_network" {
  description = "The subnet and virtual network a private endpoint for Splunk goes in. 03-to-splunk finds them by name when its test_server_enabled is true."
  value = {
    subnet_id          = module.network.subnet_ids[local.endpoints_subnet_name]
    virtual_network_id = module.network.vnet_id
  }
}

output "resource_group_name" {
  description = "Name of the resource group."
  value       = local.resource_group_name
}

output "storage_account_name" {
  description = "Name of the storage account to upload Splunk's files and Defender's onboarding file to."
  value       = local.storage_account_name
}

output "vm_name" {
  description = "Name of the Splunk VM."
  value       = local.vm_name
}
