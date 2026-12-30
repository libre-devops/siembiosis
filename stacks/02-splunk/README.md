# 02-splunk

This stack deploys a Splunk server for testing the routes. Omit it if you already run Splunk.

The server stands in for one on your own premises. It has no public address and accepts no inbound
connection from the internet. Its network security group allows SSH from one subnet only. That subnet
is reserved for a Bastion and stays empty until [06-splunk-addons](../06-splunk-addons/README.md)
deploys one for the duration of an apply. Outbound traffic leaves through a NAT gateway.

## What it deploys

| Resource | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-002` | `libre-devops/rg/azurerm` | Contains every resource below. |
| Network, security group, NAT gateway | `libre-devops/network`, `nsg`, `nat-gateway` and `public-ip` | One subnet for the VM, one for private endpoints, and an empty one reserved for a Bastion. |
| VM `vm-app-<short>-<loc>-<env>-002` | `libre-devops/linux-vm/azurerm` | Ubuntu 24.04 on its long-term kernel, 6.8. Splunk runs in [Splunk's own container image](https://github.com/splunk/docker-splunk), pinned by digest. |
| Storage account | `libre-devops/storage-account/azurerm` | Two containers for the files you upload. Shared key access is disabled. |
| Key Vault | `libre-devops/keyvault/azurerm` | Splunk's administrator password, and an SSH key that Azure requires and nothing uses. |
| Sign-in with Microsoft Entra ID | `libre-devops/vm-entra-login/azurerm` | For any principal that holds `Virtual Machine Administrator Login` on the VM. None holds it until 06-splunk-addons runs, and that stack removes the role again when it finishes. |
| Defender for Servers Plan 1, on this VM only | `libre-devops/defender-for-cloud-resources/azapi` | Only with `defender_enabled`. |
| Azure Monitor Agent | `libre-devops/linux-vm/azurerm` | Only with `azure_monitor_agent_enabled`. |

## How it works

The VM reads the uploaded files and the password with its own managed identity, over private
endpoints. Splunk can write events to `/var/siembiosis/events`, and anything three days old is removed
from that folder.

The VM restarts once, a minute after it is built, to change kernel, and the apply waits three minutes
for the restart. Splunk keeps the add-ons' checkpoints in its key value store, which is MongoDB 8.0,
and that MongoDB [does not start on Linux 6.19 or later](https://jira.mongodb.org/browse/SERVER-121912).
A container runs on its host's kernel, and Ubuntu 24.04 on Azure now follows the newest kernel, so the
VM moves to the long-term kernel that Ubuntu keeps at 6.8, `linux-azure-lts-24.04`. A Splunk server of
your own on a newer kernel is affected in the same way: Splunk starts, and every input of the Splunk
Add-on for Microsoft Security stops with `KV Store initialization failed`.

## Prerequisites

Splunk's software and licence are never in this repository, and neither is Defender's onboarding file.
You supply them:

- [Splunk Add-on for Microsoft Security](https://splunkbase.splunk.com/app/6207), 5.1.0 or later.
- [Splunk Add-on for Microsoft Cloud Services](https://splunkbase.splunk.com/app/3110), if you want Sentinel's
  tables in Splunk.
- Your Splunk licence, if you have one. Without it, Splunk runs on its 60-day trial.
- `mdatp_onboard.json`, if you want the VM's own events in Defender. In the Defender portal, go to
  Settings, Endpoints, Onboarding, and choose Linux Server and a configuration management tool.

## Deployment

### Automated deployment

Place those files beside the stacks, at the top of the repository, where git ignores them. Then run:

```sh
./ldo-siem set test_server_enabled true
./ldo-siem set accept_splunk_terms true
./ldo-siem apply all
```

`accept_splunk_terms` records that you accept
[Splunk's General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html). Between the
stacks, `apply all` performs the steps that are otherwise manual:

1. It stores this machine's public address as `admin_ip_rules`, if none is stored, so that the Key
   Vault and the storage account allow it.
2. After this stack is applied, it uploads the files, together with the SIEMbiosis apps for Splunk that
   the `direction` needs (the app that writes events for Sentinel, and the app that keeps incidents in
   sync), and restarts Splunk to load them. `./ldo-siem server upload` performs the same step on its
   own. Only a file that differs from the copy in the storage account is sent, and nothing in the
   account is deleted.
3. It requests the certificate the server generated and stores it, and
   [03-to-splunk](../03-to-splunk/README.md) registers it with Microsoft.
4. On a first run it applies this stack a second time after
   [04-to-sentinel](../04-to-sentinel/README.md), to install Azure Monitor Agent on the server, because
   the agent retrieves a data collection rule that 04-to-sentinel creates. It then stores
   `azure_monitor_agent_enabled`, so a later run needs a single pass. If you set it to `false`
   yourself, the agent is not installed.
5. It finishes with [06-splunk-addons](../06-splunk-addons/README.md), which configures the add-ons.

Defender's onboarding file is uploaded as well. Enable Defender afterwards, as in step 3 of the manual
deployment.

### Manual deployment

**1. Build the server.** `admin_ip_rules` allows your address through to the Key Vault and the storage
account.

```sh
./ldo-siem set admin_ip_rules '["203.0.113.7"]'   # your own public address
./ldo-siem apply splunk
```

**2. Upload the files,** each to its own container. The storage account's name is in the stack's
outputs.

```sh
az storage blob upload --auth-mode login --account-name <account> --container-name splunk --file <add-on>.tgz
az storage blob upload --auth-mode login --account-name <account> --container-name splunk --file <licence>
az storage blob upload --auth-mode login --account-name <account> --container-name defender --file mdatp_onboard.json
```

To send events to Sentinel, package the app from [04-to-sentinel](../04-to-sentinel/README.md#events) and
upload it to the `splunk` container as well:

```sh
tar -czf siembiosis_events.tgz -C stacks/04-to-sentinel/splunk-server siembiosis_events
```

To keep Sentinel's incidents in sync in Splunk, do the same with the app from
[03-to-splunk](../03-to-splunk/README.md#incident-synchronisation):

```sh
tar -czf siembiosis_incidents.tgz -C stacks/03-to-splunk/splunk-server siembiosis_incidents
```

**3. Start Splunk and Defender.** `accept_splunk_terms` records that you accept
[Splunk's General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html).

```sh
./ldo-siem set accept_splunk_terms true
./ldo-siem set defender_enabled true
./ldo-siem apply splunk
```

**4. Retrieve the certificate** that Splunk's add-ons use to authenticate to Microsoft. The VM
generated it on its first boot, and its private key never leaves the VM.

```sh
./ldo-siem certificate show
```

[03-to-splunk](../03-to-splunk/README.md) continues from there, with `./ldo-siem certificate rotate`.
With `test_server_enabled` set, that stack and [04-to-sentinel](../04-to-sentinel/README.md) find this
server's network and address by the names this stack gives them.
[06-splunk-addons](../06-splunk-addons/README.md) then configures the add-ons on the server, so nothing
has to be entered in Splunk.

**5. Install Azure Monitor Agent**, once [04-to-sentinel](../04-to-sentinel/README.md#events) is applied.
The agent retrieves that stack's data collection rule, which specifies the files to read. The rule is
found by its name, so there is no id to copy.

```sh
./ldo-siem set azure_monitor_agent_enabled true
./ldo-siem apply splunk
```

## Settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `accept_splunk_terms` | `false` | Splunk does not start until this is `true`. |
| `defender_enabled` | `false` | Installs Defender for Endpoint and onboards the VM. |
| `defender_server_licence_enabled` | `true` | With `defender_enabled`, a server licence for this VM, charged by the hour. A Microsoft 365 licence [does not cover servers](https://learn.microsoft.com/en-us/defender-endpoint/minimum-requirements#licensing-requirements). Set it to `false` if your subscription has a Defender for Servers plan. |
| `azure_monitor_agent_enabled` | `false` | Installs Azure Monitor Agent, which retrieves the data collection rule that `04-to-sentinel` creates. Apply that stack first. |
| `admin_ip_rules` | none | Addresses allowed to reach the Key Vault and the storage account. An apply that creates the secrets needs yours. |
| `address_space` | `10.60.0.0/24` | The virtual network's address range. |
| `bastion_address_space` | `10.60.1.0/26` | A second range, for the subnet reserved for a Bastion. Azure requires a /26 or larger. |
| `vm_size` | `Standard_D4s_v5` | Splunk needs 4 vCPUs. Check your quota first. |
| `splunk_image` | Splunk 10.4.6 | Pinned by digest. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | Resource naming and the Azure region. Keep them identical in every stack, because the stacks find each other's resources by name. |

## Operations

**Reducing cost.** Stop the server between tests with `./ldo-siem server stop`. It deallocates the VM,
so Azure charges for the disk only, and everything on the disk is kept. `./ldo-siem server start` starts
it again, and Splunk starts with it. No route carries data while the server is stopped:
`./ldo-siem status` reports it, and so do the alerts of
[05-observability](../05-observability/README.md).

Azure rejects a change to a VM that is not running. An apply or a destroy that changes the server
therefore starts it first, and reports that it did. A plan starts nothing.

**Adding a file later.** Upload it and restart Splunk with `systemctl restart splunk`, through Azure's
run command. Splunk Web listens on the VM only, and this stack deploys no means of opening it in a
browser. The add-ons are configured without it, by [06-splunk-addons](../06-splunk-addons/README.md).

**After a rebuild.** A server that is rebuilt, as it is when its first-boot settings change, generates
a new certificate. `./ldo-siem apply all` handles this: once this stack is applied it requests the
server's certificate, stores it alongside the one already held, and continues to the stacks that
register it with Microsoft and configure the add-ons with it. To do the same manually, run
`./ldo-siem certificate rotate` and apply 06-splunk-addons. In both cases,
`./ldo-siem certificate retire` then removes the old certificate, for which no server holds the private
key any longer.
