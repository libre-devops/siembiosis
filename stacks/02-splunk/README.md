# 02-splunk

A Splunk server to prove the routes against. Leave this stack out if you already have Splunk.

It stands in for a server on your own premises. Nothing on the internet can reach it: it has no
public address, and the security group lets in SSH from one subnet alone, which is kept for a Bastion
and is empty until [06-splunk-addons](../06-splunk-addons/README.md) puts one there for the length of an
apply. It goes out through a NAT gateway.

## What it deploys

| What | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-002` | `libre-devops/rg/azurerm` | Holds everything below. |
| Network, security group, NAT gateway | `libre-devops/network`, `nsg`, `nat-gateway` and `public-ip` | One subnet for the VM, one for private endpoints, and an empty one for a Bastion. |
| VM `vm-app-<short>-<loc>-<env>-002` | `libre-devops/linux-vm/azurerm` | Ubuntu 24.04 on its long-term kernel, 6.8. Splunk runs in [Splunk's own container](https://github.com/splunk/docker-splunk), pinned by digest. |
| Storage account | `libre-devops/storage-account/azurerm` | Two containers for the files you upload. No shared keys. |
| Key Vault | `libre-devops/keyvault/azurerm` | Splunk's administrator password, and an SSH key that Azure requires and nothing uses. |
| Sign-in with Microsoft Entra ID | `libre-devops/vm-entra-login/azurerm` | For whoever holds `Virtual Machine Administrator Login` on the VM. Nobody does until 06-splunk-addons runs, and it takes the role away again. |
| Defender for Servers Plan 1, on this VM only | `libre-devops/defender-for-cloud-resources/azapi` | Only with `defender_enabled`. |
| Azure Monitor Agent | `libre-devops/linux-vm/azurerm` | Only with `azure_monitor_agent_enabled`. |

The VM reads the files and the password as its own managed identity, over private endpoints. Splunk can
write events to `/var/siembiosis/events`, which is emptied of anything three days old.

The VM restarts once, a minute after it is built, to change kernel, and the apply waits three minutes for it. Splunk keeps the add-ons'
checkpoints in its key value store, which is MongoDB 8.0, and that MongoDB
[does not start on Linux 6.19 or later](https://jira.mongodb.org/browse/SERVER-121912). A container runs on
its host's kernel, and Ubuntu 24.04 on Azure now follows the newest, so the VM moves to the one Ubuntu
keeps at 6.8, `linux-azure-lts-24.04`. A Splunk of your own on a newer kernel has the same trouble:
Splunk starts, and every input of the Splunk Add-on for Microsoft Security stops with
`KV Store initialization failed`.

## Use it

Splunk's software and licence are never in this repository, and neither is Defender's onboarding file.
You bring them:

- [Splunk Add-on for Microsoft Security](https://splunkbase.splunk.com/app/6207), 5.1.0 or later.
- [Splunk Add-on for Microsoft Cloud Services](https://splunkbase.splunk.com/app/3110), if you want Sentinel's
  tables in Splunk.
- Your Splunk licence, if you have one. Without it Splunk runs on its 60-day trial.
- `mdatp_onboard.json`, if you want the VM's own events in Defender. In the Defender portal, go to
  Settings, Endpoints, Onboarding, and choose Linux Server and a configuration management tool.

### In one apply

Put those files beside the stacks, at the top of the repository, where git ignores them. Then:

```sh
./ldo-siem set test_server_enabled true
./ldo-siem set accept_splunk_terms true
./ldo-siem apply all
```

`accept_splunk_terms` says that you accept
[Splunk's General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html). Between the
stacks, `apply all` does what would otherwise be done by hand:

1. It keeps this machine's public address as `admin_ip_rules`, where none is kept, so that the Key Vault
   and the storage account let it through.
2. Once this stack is applied it uploads the files, with the app that writes events for Sentinel, and
   restarts Splunk with them. `./ldo-siem server upload` does the same on its own. Only a file that
   differs from what the account holds is sent, and nothing there is deleted.
3. It asks the server for the certificate it made and keeps it, and
   [03-to-splunk](../03-to-splunk/README.md) gives it to Microsoft.
4. On a first run it applies this stack once more after [04-to-sentinel](../04-to-sentinel/README.md),
   to put Azure Monitor Agent on the server: the agent fetches a rule which that stack makes. It keeps
   `azure_monitor_agent_enabled`, so a later run takes one pass. Keep it `false` yourself and the agent
   is left off.
5. It ends with [06-splunk-addons](../06-splunk-addons/README.md), which sets up the add-ons.

Defender's onboarding file is uploaded too. Switch Defender on afterwards, as step 3 below does.

### A step at a time

**1. Build the server.** `admin_ip_rules` lets your address through to the Key Vault and the storage
account.

```sh
./ldo-siem set admin_ip_rules '["203.0.113.7"]'   # your own public address
./ldo-siem apply splunk
```

**2. Upload the files,** each to its own container. The account's name is in the stack's outputs.

```sh
az storage blob upload --auth-mode login --account-name <account> --container-name splunk --file <add-on>.tgz
az storage blob upload --auth-mode login --account-name <account> --container-name splunk --file <licence>
az storage blob upload --auth-mode login --account-name <account> --container-name defender --file mdatp_onboard.json
```

To send events to Sentinel, pack the app from [04-to-sentinel](../04-to-sentinel/README.md#events) and upload
it to the `splunk` container too:

```sh
tar -czf siembiosis_events.tgz -C stacks/04-to-sentinel/splunk-server siembiosis_events
```

To keep Sentinel's incidents in step in Splunk, do the same with the app from
[03-to-splunk](../03-to-splunk/README.md#incidents-kept-in-step):

```sh
tar -czf siembiosis_incidents.tgz -C stacks/03-to-splunk/splunk-server siembiosis_incidents
```

**3. Start Splunk and Defender.** `accept_splunk_terms` says that you accept
[Splunk's General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html).

```sh
./ldo-siem set accept_splunk_terms true
./ldo-siem set defender_enabled true
./ldo-siem apply splunk
```

**4. Get the certificate** Splunk's add-ons sign in to Microsoft with. The VM made it on its first
boot, and its private key never leaves the VM.

```sh
./ldo-siem certificate show
```

[03-to-splunk](../03-to-splunk/README.md) takes it from there, with `./ldo-siem certificate rotate`. Set
`test_server_enabled`, and that stack and [04-to-sentinel](../04-to-sentinel/README.md) find this server's
network and address by the names this stack gives them. [06-splunk-addons](../06-splunk-addons/README.md)
then sets up the add-ons on it, so there is nothing to type into Splunk.

**5. Put Azure Monitor Agent on it**, once [04-to-sentinel](../04-to-sentinel/README.md#events) is applied.
The agent fetches that stack's rule, which says which files to read. The rule is known by its name, so there
is no id to copy.

```sh
./ldo-siem set azure_monitor_agent_enabled true
./ldo-siem apply splunk
```

To save money, switch the VM off between tests with `az vm deallocate`. Start it again before the next
apply or destroy: Azure refuses to change a VM that is off, and the run stops with a 409.

To add a file later, upload it and restart Splunk with `systemctl restart splunk`, through Azure's run
command. Splunk Web listens on the VM alone, and this stack builds no way to open it in a browser. The
add-ons are set up without it, by [06-splunk-addons](../06-splunk-addons/README.md).

A server that is built again, as it is when its first-boot settings change, makes a new certificate.
`./ldo-siem apply all` carries it on: it asks the server for its certificate once this stack is applied,
keeps it beside the one held, and goes on to the stacks that give it to Microsoft and set the add-ons up
with it. To do the same by hand, run `./ldo-siem certificate rotate` and apply 06-splunk-addons. Either
way, `./ldo-siem certificate retire` then drops the old one, which no server holds the key for any more.

## Settings

| Variable | Default | Use |
| --- | --- | --- |
| `accept_splunk_terms` | `false` | Splunk does not start until this is `true`. |
| `defender_enabled` | `false` | Installs Defender for Endpoint and onboards the VM. |
| `defender_server_licence_enabled` | `true` | With `defender_enabled`, a server licence for this VM. It is charged by the hour. A Microsoft 365 licence [does not cover servers](https://learn.microsoft.com/en-us/defender-endpoint/minimum-requirements#licensing-requirements). Set it to `false` if your subscription has a Defender for Servers plan. |
| `azure_monitor_agent_enabled` | `false` | Installs Azure Monitor Agent, which fetches the rule `04-to-sentinel` makes. Apply that stack first. |
| `admin_ip_rules` | none | Addresses that reach the Key Vault and the storage account. An apply that makes the secrets needs yours. |
| `address_space` | `10.60.0.0/24` | The network's range. |
| `bastion_address_space` | `10.60.1.0/26` | A second range, for the subnet a Bastion goes in. Azure asks for a /26 or larger. |
| `vm_size` | `Standard_D4s_v5` | Splunk asks for 4 vCPUs. Check your quota first. |
| `splunk_image` | Splunk 10.4.6 | By digest. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The names and the region. Keep them the same in every stack: that is how the stacks find each other. |
