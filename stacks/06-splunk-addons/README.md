# 06-splunk-addons

Sets up Splunk's two Microsoft add-ons on the server [02-splunk](../02-splunk/README.md) built, so that
nobody opens Splunk Web: the account each signs in to Microsoft with, and an input for each route into
Splunk. Leave this stack out if you have Splunk of your own, and use
[the role it runs](#a-splunk-of-your-own) there.

Nothing can reach that server from outside. So each apply puts a Bastion in its network, runs an
Ansible role through it, and takes the Bastion away again.

![One apply in six steps. 02-splunk builds the server and Splunk starts in it. The server makes its own certificate, and the public half goes to the app registration. 06-splunk-addons opens a Bastion in the subnet kept for one. The Ansible role signs in through it with Entra ID and sets the add-ons up. The add-ons sign in to Microsoft and start to pull from Microsoft Graph and the Event Hubs. The Bastion is removed once the role has run.](../../docs/diagrams/export/siembiosis-Test-server.svg)

> [!NOTE]
> Applied twice on 30 December 2026 to a test server built from nothing that day. The first apply set
> both add-ons up, and the second changed nothing. [Proven so far](../../docs/design.md#proven-so-far)
> says what was seen.

## What it does

| What | Module | Notes |
| --- | --- | --- |
| A Bastion `bas-<short>-<loc>-<env>-006` and its public address, for the length of an apply | `libre-devops/bastion-session/azurerm` | In the subnet 02-splunk keeps for one. The module's scripts make both and delete both, so neither is in state and nothing is charged between applies. |
| The role [`libre_devops.splunk_microsoft_addons`](https://github.com/libre-devops/ansible-role-splunk-microsoft-addons), run on the server | `libre-devops/role/ansible` | Makes an account called `siembiosis` in each add-on, and the inputs below. |

Nothing of this stack's stays in Azure. It finds the server, its network and the app registration by
name, as the other stacks find each other.

| Input | Add-on | Reads | Arrives in Splunk as |
| --- | --- | --- | --- |
| `siembiosis_incidents` | Splunk Add-on for Microsoft Security | Incidents and their alerts, from Microsoft Graph | `ms365:defender:incident`, `ms365:defender:incident:alerts` |
| `siembiosis_defender` | Splunk Add-on for Microsoft Security | Defender's events, from the hub `evh-defender` | `ms:defender:eventhub` |
| `siembiosis_sentinel` | Splunk Add-on for Microsoft Cloud Services | Sentinel's tables, from the hub `evh-sentinel`. Only when `sentinel_tables` names one | `mscs:azure:eventhub` |

## How it signs in

| To | As | With |
| --- | --- | --- |
| The server | You, or whatever runs Terraform | A certificate Microsoft Entra ID issues, which lasts about an hour. The session gives you `Virtual Machine Administrator Login` on the server when it opens, and takes it away when it closes. The SSH key in the vault is not used. |
| Splunk | Its administrator | The password, which the role reads from `/run/siembiosis/splunk.password` on the server. |
| Microsoft, from the add-ons | The app registration [03-to-splunk](../03-to-splunk/README.md) made | The certificate the server made on its first boot, which the role reads from `/etc/siembiosis` on the server. |

The role is told where the password and the private key are, and reads them there. Neither passes
through the machine that runs Terraform, and neither is in state or in a plan.

## Use it

It needs, first:

- [02-splunk](../02-splunk/README.md) applied, with Splunk started and both add-ons uploaded.
- [03-to-splunk](../03-to-splunk/README.md) applied, and the server's certificate given to Microsoft with
  `./ldo-siem certificate rotate`.
- On the machine that runs Terraform: Linux or WSL, `ansible-core`, `jq` and `ssh`, beside the Azure CLI.
  The session adds the CLI's `bastion` and `ssh` extensions if they are missing.
- Owner on the subscription, or another role that may assign roles, for the sign-in role the session
  gives you.

```sh
./ldo-siem set test_server_enabled true   # already set, if 03-to-splunk and 04-to-sentinel use the server
./ldo-siem apply splunk-addons
```

An apply takes about twenty minutes, nearly all of it Azure: eleven and a half to make the Bastion and
six to delete it, both times it was tried. The role itself runs for seconds. A Standard Bastion is
charged by the hour while it is there, which comes to a few pence an apply.

Every apply runs the role, and a run that finds everything as it should be only reads. So apply the
stack again whenever the server may have changed:

- After `./ldo-siem certificate new`, to give the add-ons the server's new certificate.
- After 02-splunk has built the server again.
- After changing `sentinel_tables`, or a setting below.

`./ldo-siem apply all` takes this stack last, so it does the same. With the test server in use it also
asks the server for its certificate after 02-splunk and keeps it, so a server that was built again in
that run reaches this stack with Microsoft already holding its new certificate.

To see that events arrive, search Splunk for `index=main sourcetype=ms365:defender:incident`, or wait
for [05-observability](../05-observability/README.md) to say when they stop.

### When a run fails

A role run that fails stops the apply before the Bastion is deleted. The next apply of this stack
deletes it first, and so does a destroy. To delete it straight away, run the close script the stack's
`session` output names, with the working directory it names as its one argument:

```sh
stacks/06-splunk-addons/.terraform/modules/bastion_session/scripts/close.sh stacks/06-splunk-addons/.terraform/bastion-session/splunk-addons
```

It deletes only a Bastion and a public address tagged as this session's, and does nothing when no
session is open.

| The run stops with | What to do |
| --- | --- |
| `The add-on ... is not installed` | Upload the add-on to the `splunk` container and restart Splunk, as [02-splunk](../02-splunk/README.md#use-it) says. |
| `/run/siembiosis/splunk.password: No such file or directory` | Splunk has not started on the server. Set `accept_splunk_terms` and apply 02-splunk. |
| `Splunk's key value store is failed, not ready` | The server is not on the kernel 02-splunk moves it to. Apply 02-splunk, which says why in its README. |
| A sign-in to the server that is refused, after the Bastion is up | The sign-in role had not reached the server in time. Apply again. |

## A Splunk of your own

This stack is for the test server alone: it knows where that server keeps its password and its
certificate. For a Splunk of your own, run the same role from your own Ansible, with the
`splunk_settings` output of [03-to-splunk](../03-to-splunk/README.md) as its variables. The
[role's README](https://github.com/libre-devops/ansible-role-splunk-microsoft-addons#readme) says how, and
what it has and has not been tried on.

## Settings

| Variable | Default | Use |
| --- | --- | --- |
| `test_server_enabled` | `false` | `true` when 02-splunk is applied. `false`, and the stack looks for nothing and does nothing. |
| `sentinel_tables` | none | The same setting [03-to-splunk](../03-to-splunk/README.md) takes. With a table named, the Cloud Services add-on gets an input for Sentinel's hub. |
| `splunk_index` | `main` | The index every input writes to. It has to exist. |
| `splunk_incidents_interval` | `60` | Seconds between collections of incidents. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The names and the region. Keep them the same in every stack: that is how the stacks find each other. |
