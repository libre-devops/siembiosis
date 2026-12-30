# Sets up Splunk's two Microsoft add-ons on the server 02-splunk built, so that nobody opens Splunk Web:
# the account each signs in to Microsoft with, and an input for each route into Splunk. Nothing can
# reach that server from outside, so each apply puts a Bastion in its network, runs an Ansible role
# through it and takes the Bastion away again.
module "tags" {
  source  = "libre-devops/tags/azurerm"
  version = "~> 4.0"

  cost_centre     = var.cost_centre
  owner           = var.owner
  deployed_branch = var.deployed_branch
  deployed_repo   = var.deployed_repo
  additional_tags = { Application = "siembiosis" }

  include_timestamp_tags = false
}

# The way in. The module's scripts make the Bastion and its public address with the Azure CLI and
# delete both when the role has run, so neither is ever in state. Whoever runs Terraform signs in to the
# server as themselves, with a certificate from Microsoft Entra ID that lasts about an hour, and holds the
# role that allows it only while the session is open.
module "bastion_session" {
  source  = "libre-devops/bastion-session/azurerm"
  version = "~> 4.0"
  count   = var.test_server_enabled ? 1 : 0

  resource_group_id = data.azurerm_resource_group.test_server[0].id
  location          = var.location
  tags              = module.tags.tags

  name      = "splunk-addons"
  configure = true

  bastion = {
    name      = local.bastion_name
    subnet_id = data.azurerm_subnet.bastion[0].id
  }

  targets = {
    (local.test_server_vm_name) = {
      id       = data.azurerm_virtual_machine.test_server[0].id
      triggers = { build = data.azapi_resource.test_server[0].output.build }
    }
  }

  # The Bastion goes once the role has run.
  close_after = [module.splunk_addons[*].run_ids]
}

# The role talks to the add-ons' own REST handlers on the server, as Splunk Web does. It reads Splunk's
# password and the certificate's private key from the files the server keeps them in, so neither passes
# through this machine or into state. A second run changes nothing, and one after
# `ldo-siem certificate new` gives the add-ons the new certificate.
module "splunk_addons" {
  source  = "libre-devops/role/ansible"
  version = "~> 4.1"
  count   = var.test_server_enabled ? 1 : 0

  name = "splunk-addons"
  # By commit until the role's first release is tagged.
  roles = [{ name = "libre_devops.splunk_microsoft_addons", src = "git+https://github.com/libre-devops/ansible-role-splunk-microsoft-addons.git", version = "f4a25fcacfa8967d24c614be214186c88c9b5b0a" }]
  hosts = module.bastion_session[0].ansible_hosts
  vars  = local.role_vars

  # Ubuntu has the Python the role needs, and the role uses no facts.
  gather_facts = false
  # The session has already signed in to the server once by the time it hands the hosts over.
  wait_for_ssh = false
  # The Bastion is opened for every apply, so every apply runs the role: it is how a new certificate
  # on the server reaches the add-ons.
  run_on_every_apply = true
}
