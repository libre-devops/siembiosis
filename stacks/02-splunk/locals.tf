locals {
  env = terraform.workspace

  resource_group_name   = "rg-${var.short}-${var.loc}-${local.env}-002"
  vnet_name             = "vnet-${var.short}-${var.loc}-${local.env}-002"
  nsg_name              = "nsg-${var.short}-${var.loc}-${local.env}-002"
  nat_gateway_name      = "ng-${var.short}-${var.loc}-${local.env}-002"
  public_ip_name        = "pip-${var.short}-${var.loc}-${local.env}-002"
  ssh_key_name          = "sshkey-${var.short}-${var.loc}-${local.env}-002"
  vm_name               = "vm-app-${var.short}-${var.loc}-${local.env}-002"
  dns_link_name         = "pdnsvnl-${var.short}-${var.loc}-${local.env}-002"
  vm_subnet_name        = "snet-splunk-${local.vnet_name}"
  endpoints_subnet_name = "snet-pep-${local.vnet_name}"
  # Azure gives a Bastion's subnet its name.
  bastion_subnet_name = "AzureBastionSubnet"

  # Every Azure customer shares these two names, so each holds four letters worked out from the
  # subscription: the same on every run, and different for the next person.
  unique = join("", [for i in range(4) : substr("abcdefghijklmnop", parseint(substr(sha256(data.azurerm_client_config.current.subscription_id), i, 1), 16), 1)])

  # A vault's name has 24 characters at most, so a longer workspace name is cut to three.
  key_vault_name       = "kv-${var.short}-${var.loc}-${substr(local.env, 0, 3)}-${local.unique}-002"
  storage_account_name = "sa${var.short}${var.loc}${local.env}${local.unique}002"

  # The vault and the storage account have a public side only while an address is allowed through it.
  public_side_open = length(var.admin_ip_rules) > 0

  vm_subnet_prefix        = cidrsubnet(var.address_space, 1, 0)
  endpoints_subnet_prefix = cidrsubnet(var.address_space, 1, 1)

  password_secret = "splunk-admin-password"

  # Where Splunk writes the events that go to Microsoft Sentinel. It is the folder 04-to-sentinel's rule
  # reads unless told otherwise.
  events_folder = "/var/siembiosis/events"

  # The rule 04-to-sentinel makes for Splunk's events, by the names that stack gives it. It is not looked
  # up: 04-to-sentinel is destroyed before this stack, and a rule that is gone would stop the destroy.
  events_rule_id = "/subscriptions/${data.azurerm_client_config.current.subscription_id}/resourceGroups/rg-${var.short}-${var.loc}-${local.env}-004/providers/Microsoft.Insights/dataCollectionRules/dcr-${var.short}-${var.loc}-${local.env}-004"

  # The private addresses the VM reaches: the vault for one password, the account for its files.
  private_dns_zones = {
    vault = "privatelink.vaultcore.azure.net"
    blob  = "privatelink.blob.core.windows.net"
  }

  # What the VM is built with. Nothing in it is secret, and changing it replaces the VM.
  cloud_init = "#cloud-config\n${yamlencode({
    package_update = true
    packages       = ["docker.io"]
    write_files = [
      { path = "/usr/local/sbin/siembiosis", permissions = "0755", content = file("${path.module}/vm/siembiosis.py") },
      { path = "/usr/local/sbin/siembiosis-certificate", permissions = "0755", content = file("${path.module}/vm/siembiosis-certificate.sh") },
      { path = "/usr/local/sbin/siembiosis-defender", permissions = "0755", content = file("${path.module}/vm/siembiosis-defender.sh") },
      { path = "/usr/local/sbin/siembiosis-kernel", permissions = "0755", content = file("${path.module}/vm/siembiosis-kernel.sh") },
      { path = "/etc/systemd/system/splunk.service", permissions = "0644", content = templatefile("${path.module}/vm/splunk.service.tftpl", { image = var.splunk_image, events_folder = local.events_folder }) },
      # The user Splunk's container runs as owns the folder. Splunk never deletes what it writes there, so
      # systemd does after three days. It leaves the month folders alone, even empty ones.
      { path = "/etc/tmpfiles.d/siembiosis.conf", permissions = "0644", content = <<-EOT
        d ${local.events_folder} 0750 41812 41812 3d
        X ${local.events_folder}/year=*/month=*
      EOT
      },
      { path = "/etc/siembiosis/settings.json", permissions = "0644", content = jsonencode({
        storage_account = local.storage_account_name
        key_vault       = local.key_vault_name
        password_secret = local.password_secret
      }) },
    ]
    runcmd = [
      ["systemctl", "daemon-reload"],
      ["systemd-tmpfiles", "--create", "/etc/tmpfiles.d/siembiosis.conf"],
      # Azure Monitor Agent logs two errors a second for each month it looks for and does not find.
      ["bash", "-c", "install -d -o 41812 -g 41812 -m 0700 ${local.events_folder}/year={2026..2035}{,/month={01..12}}"],
      ["/usr/local/sbin/siembiosis-certificate"],
      # The kernel Splunk's key value store starts on. The server is still on the image's own until it
      # restarts, which the start script sees to.
      ["/usr/local/sbin/siembiosis-kernel"],
    ]
  })}"

  # What the VM is told each time one of the two switches changes. A server that is not yet on a
  # long-term kernel restarts in a minute, once Azure has this script's answer, and Splunk starts with
  # the server. That happens once, on the first apply.
  start_script = join("\n", concat(
    ["set -eu", "cloud-init status --wait > /dev/null || true", "kernel=$(/usr/local/sbin/siembiosis-kernel)"],
    var.defender_enabled ? ["/usr/local/sbin/siembiosis-defender"] : [],
    var.accept_splunk_terms ? [
      "touch /etc/siembiosis/splunk-terms-accepted",
      "systemctl enable splunk.service",
      "if [ \"$kernel\" = ready ]; then systemctl start --no-block splunk.service; fi",
      ] : [
      "systemctl disable --now splunk.service",
      "rm -f /etc/siembiosis/splunk-terms-accepted",
    ],
    ["if [ \"$kernel\" != ready ]; then shutdown --reboot +1 'Restarting on the long-term kernel'; fi"],
  ))
}
