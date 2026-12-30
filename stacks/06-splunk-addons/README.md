# 06-splunk-addons

This stack configures Splunk's two Microsoft add-ons on the test server that
[02-splunk](../02-splunk/README.md) deploys, without anyone opening Splunk Web. It creates the account
each add-on uses to authenticate to Microsoft, and an input for each route into Splunk. Omit this
stack if you run your own Splunk, and use
[the role it runs](#using-the-role-on-your-own-splunk) there.

The server accepts no inbound connection from outside its network. Each apply therefore deploys a
Bastion in the server's network, runs an Ansible role through it, and removes the Bastion again.

![One apply in six steps. 02-splunk deploys the server and Splunk starts on it. The server generates its own certificate, and the public half is added to the app registration. 06-splunk-addons deploys a Bastion in the subnet reserved for one. The Ansible role authenticates through it with Microsoft Entra ID and configures the add-ons. The add-ons authenticate to Microsoft and start to pull from Microsoft Graph and the Event Hubs. The Bastion is removed once the role has run.](../../docs/diagrams/export/siembiosis-Test-server.svg)

## What it deploys

| Resource | Module | Notes |
| --- | --- | --- |
| A Bastion `bas-<short>-<loc>-<env>-006` and its public address, for the duration of an apply | `libre-devops/bastion-session/azurerm` | Deployed in the subnet 02-splunk reserves for one. The module's scripts create both and delete both, so neither is in state and nothing is charged between applies. |
| The role [`libre_devops.splunk_microsoft_addons`](https://github.com/libre-devops/ansible-role-splunk-microsoft-addons), run on the server | `libre-devops/role/ansible` | Creates an account named `siembiosis` in each add-on, and the inputs below. |

This stack leaves nothing in Azure. It finds the server, its network and the app registration by
name, as the other stacks find each other's resources.

The role creates these inputs:

| Input | Add-on | Source | Sourcetype in Splunk |
| --- | --- | --- | --- |
| `siembiosis_incidents` | Splunk Add-on for Microsoft Security | Incidents and their alerts, from Microsoft Graph | `ms365:defender:incident`, `ms365:defender:incident:alerts` |
| `siembiosis_defender` | Splunk Add-on for Microsoft Security | Defender's events, from the Event Hub `evh-defender` | `ms:defender:eventhub` |
| `siembiosis_sentinel` | Splunk Add-on for Microsoft Cloud Services | Sentinel's tables, from the Event Hub `evh-sentinel`. Only when `sentinel_tables` names a table | `mscs:azure:eventhub` |

## How it works

Each connection the apply makes authenticates as follows:

| To | As | With |
| --- | --- | --- |
| The server | You, or the identity that runs Terraform | A certificate issued by Microsoft Entra ID, which is valid for about an hour. The session assigns you `Virtual Machine Administrator Login` on the server when it opens, and removes the role when it closes. The SSH key in the Key Vault is not used. |
| Splunk | Its administrator | The password, which the role reads from `/run/siembiosis/splunk.password` on the server. |
| Microsoft, from the add-ons | The app registration that [03-to-splunk](../03-to-splunk/README.md) deploys | The certificate the server generated on its first boot, which the role reads from `/etc/siembiosis` on the server. |

The role is given the locations of the password and the private key, and reads them on the server.
Neither passes through the machine that runs Terraform, and neither appears in state or in a plan.

## Prerequisites

- [02-splunk](../02-splunk/README.md) applied, with Splunk started and both add-ons uploaded.
- [03-to-splunk](../03-to-splunk/README.md) applied, and the server's certificate registered with
  Microsoft with `./ldo-siem certificate rotate`.
- On the machine that runs Terraform: Linux or WSL, `ansible-core`, `jq` and `ssh`, in addition to the
  Azure CLI. The session installs the CLI's `bastion` and `ssh` extensions if they are missing.
- Owner on the subscription, or another role that can assign roles, because the session assigns you
  the sign-in role.

## Deployment

```sh
./ldo-siem set test_server_enabled true   # already set, if 03-to-splunk and 04-to-sentinel use the server
./ldo-siem apply splunk-addons
```

An apply takes about twenty minutes, nearly all of it spent in Azure: about eleven and a half minutes
to create the Bastion and six to delete it. The role itself runs for seconds.

`./ldo-siem apply all` applies this stack last, so it has the same effect. With the test server in
use, it also requests the server's certificate after 02-splunk and stores it, so a server that was
rebuilt in that run reaches this stack with its new certificate already registered with Microsoft.

## Settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `test_server_enabled` | `false` | Set to `true` when 02-splunk is applied. When `false`, the stack looks up nothing and does nothing. |
| `sentinel_tables` | none | The same setting [03-to-splunk](../03-to-splunk/README.md) uses. When it names a table, the Cloud Services add-on gets an input for Sentinel's Event Hub. |
| `splunk_index` | `main` | The index every input writes to. It must already exist. |
| `splunk_incidents_interval` | `60` | Seconds between collections of incidents. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | Resource naming and the Azure region. Keep them identical in every stack, because the stacks find each other's resources by name. |

## Operations

Every apply runs the role, and a run that finds everything already configured only reads. Apply the
stack again whenever the server may have changed:

- After `./ldo-siem certificate new`, to give the add-ons the server's new certificate.
- After 02-splunk has rebuilt the server.
- After a change to `sentinel_tables`, or to one of the settings above.

To confirm that events arrive, search Splunk for `index=main sourcetype=ms365:defender:incident`, or
rely on [05-observability](../05-observability/README.md), which raises an alert when they stop.

### Troubleshooting

A role run that fails stops the apply before the Bastion is deleted. The next apply of this stack
deletes it first, as does a destroy. To delete it immediately, run the close script that the stack's
`session` output names, with the working directory it names as the only argument:

```sh
stacks/06-splunk-addons/.terraform/modules/bastion_session/scripts/close.sh stacks/06-splunk-addons/.terraform/bastion-session/splunk-addons
```

The script deletes only a Bastion and a public address tagged as belonging to this session, and does
nothing when no session is open.

| The run stops with | Resolution |
| --- | --- |
| `The add-on ... is not installed` | Upload the add-on to the `splunk` container and restart Splunk, as described in [02-splunk](../02-splunk/README.md#manual-deployment). |
| `/run/siembiosis/splunk.password: No such file or directory` | Splunk has not started on the server. Set `accept_splunk_terms` and apply 02-splunk. |
| `Splunk's key value store is failed, not ready` | The server is not running the kernel that 02-splunk moves it to. Apply 02-splunk. Its [README](../02-splunk/README.md#how-it-works) explains why. |
| A sign-in to the server that is rejected, after the Bastion is deployed | The sign-in role assignment had not taken effect on the server in time. Apply again. |

## Using the role on your own Splunk

This stack supports the test server only, because it relies on where that server keeps its password
and its certificate. For your own Splunk, run the same role from your own Ansible, with the
`splunk_settings` output of [03-to-splunk](../03-to-splunk/README.md) as its variables. The
[role's README](https://github.com/libre-devops/ansible-role-splunk-microsoft-addons#readme) describes
how, and which platforms it has and has not been tested on.

## Cost

A Standard Bastion is charged by the hour while it exists, which comes to a few pence for each apply.
The Bastion and its public address are deleted at the end of every apply, so nothing is charged between
applies.
