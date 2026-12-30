# 03-to-splunk

Everything that goes from Microsoft to Splunk: incidents, raw Defender events, and the Microsoft Sentinel
tables you list.

## What it deploys

| What | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-003` | `libre-devops/rg/azurerm` | Holds everything below but the app registration. |
| App registration `sp-<short>-<loc>-<env>-splunk` | `libre-devops/service-principal/azuread` | Splunk signs in as this, with a certificate. It has `SecurityIncident.Read.All` and nothing else. |
| Event Hubs namespace, with the hub `evh-defender` | `libre-devops/event-hubs/azurerm` | Shared keys off. Splunk has a consumer group of its own, and each hub keeps events for 7 days. |
| `Azure Event Hubs Data Receiver` on each hub | `libre-devops/role-assignment/azurerm` | For the app registration. |
| The hub `evh-sentinel`, and a data export rule on the workspace | `libre-devops/log-analytics-data-export/azurerm` | Only with `sentinel_tables`. |
| A private endpoint to the hubs | `libre-devops/private-endpoint/azurerm` | Only with `private_endpoint` or `test_server_enabled`. |
| A storage account for Defender | `libre-devops/storage-account/azurerm` | Only with `defender_storage_enabled`. |

The app registration can also send Splunk's raw events to Sentinel, from a server without Azure Arc:
[04-to-sentinel](../04-to-sentinel/README.md#events) finds it by name.

The app registration and its permission need a role that can consent for the whole tenant, such as
Privileged Role Administrator.

## Use it

**1. Give it Splunk's public certificate.** Whoever runs Splunk makes the pair, keeps the private key and
gives you the certificate. `./ldo-siem certificate rotate` keeps it with the environment's settings and
applies the stack.

```sh
./ldo-siem certificate rotate splunk.crt.pem
```

The server `02-splunk` builds made a pair of its own, which the same command fetches when it is given no
file. `test_server_enabled` gives that server a private endpoint to the hubs. The stack finds its network
by name, so there are no ids to copy.

```sh
./ldo-siem set test_server_enabled true
./ldo-siem certificate rotate
```

**2. Turn on Defender's stream.** It is a setting of the tenant, so it is not in Terraform. Sign in with
`az login` as a Security Administrator who is also a Contributor on the namespace. The command finds the
namespace by its name, and streams to `evh-defender`.

```sh
./ldo-siem stream set
```

`./ldo-siem stream show` lists what the tenant streams, and where to.

**3. See what reaches the hub** before Splunk has anything to do with it. You need
`Azure Event Hubs Data Receiver` yourself for this.

```sh
python3 -m pip install azure-eventhub azure-identity
./ldo-siem hub read
```

It reads `evh-defender` unless you name the other hub, as in `./ldo-siem hub read evh-sentinel`.

Once the hubs are closed to the internet, run it from the network with the private endpoint.

**4. Give the Splunk team** the `splunk_settings` output. In the Splunk Add-on for Microsoft Security
they add an account with their certificate, a Microsoft 365 Defender Incidents input, and a Microsoft
Defender Event Hub input. The Ansible role
[`libre_devops.splunk_microsoft_addons`](https://github.com/libre-devops/ansible-role-splunk-microsoft-addons)
does all three from those settings, with no visit to Splunk Web. For the test server,
[06-splunk-addons](../06-splunk-addons/README.md) runs it for you.

**5. Send Sentinel tables too**, if you want them. This needs [01-platform](../01-platform/README.md),
in the same region.

```sh
./ldo-siem set sentinel_tables '["AuditLogs", "SigninLogs"]'
./ldo-siem apply to-splunk
```

A new rule can take half an hour to start, and it sends what arrives from then on, never what is
already in the table. [Some tables cannot be exported](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-data-export#unsupported-tables),
and Azure charges for each GB that is. The Splunk team reads `evh-sentinel` with the Splunk Add-on for
Microsoft Cloud Services: an Azure account with the same certificate, and an Azure Event Hub input that
keeps the default sourcetype, `mscs:azure:eventhub`.

To stop Defender's stream, run `./ldo-siem stream remove`. Do that before you destroy the stack:
Defender keeps the setting when its hub is gone.

## Incidents kept in step

Splunk follows what Microsoft Sentinel says of each incident. With `SecurityIncident` among
`sentinel_tables`, Sentinel's every change to an incident reaches Splunk as a row from `evh-sentinel`.
The app in [splunk-server/siembiosis_incidents](splunk-server/siembiosis_incidents/default) keeps each
incident's newest state in a lookup, so a close, a new severity or a new owner in Sentinel shows in
Splunk a few minutes later:

```
| inputlookup siembiosis_incidents
```

| Field | What it holds |
| --- | --- |
| `siem`, `workspace`, `incident` | Where the incident is: `sentinel`, the workspace's name, and the incident's id there. Together they are the key |
| `number`, `title`, `url` | What Sentinel calls it, and where to open it |
| `status` | `New`, `Active` or `Closed` |
| `classification`, `classification_reason` | Why it was closed, such as `BenignPositive` and `SuspiciousButExpected`. Empty until it is |
| `severity` | `Informational`, `Low`, `Medium` or `High` |
| `owner`, `owner_name` | Who it is assigned to, by sign-in name in lower case, and by name. Empty when nobody is |
| `created`, `modified`, `modified_by` | When Sentinel made it, when it last changed, and who or what changed it |
| `provider_incident` | Its number in the Defender portal, where the workspace is connected to it. It matches `id` in what the Splunk Add-on for Microsoft Security reads from Microsoft Graph |

`ldo-siem apply all` and `ldo-siem server upload` install the app on the test server. On a Splunk of your
own, the Splunk team packs the folder and installs it on the search head that has the add-on's index:

```sh
tar -czf siembiosis_incidents.tgz -C stacks/03-to-splunk/splunk-server siembiosis_incidents
```

- The search **SIEMbiosis: keep incidents in step** runs every five minutes, reads the rows Splunk indexed
  in the last day, and writes what is newer than the lookup holds.
- The search **SIEMbiosis: read every incident again** fills the lookup from everything in the index. Run
  it by hand once, after the app is installed.
- The search **SIEMbiosis: send changes to Microsoft Sentinel** is for both ways, and does nothing until
  it is switched on: see [Asking for a change](#asking-for-a-change).
- The rows are read from the index `main`. If the input writes to another, say so in the app's
  `local/macros.conf`, in the macro `siembiosis_incidents_source`. On the test server `ldo-siem` writes
  that for you from `splunk_index`.

Sentinel leads and Splunk follows: a change made to the lookup stays in Splunk, and the next change in
Sentinel writes over it. `./ldo-siem prove sync` shows it working on the test server.

### Asking for a change

With [`sync_back`](../04-to-sentinel/README.md#changes-to-incidents), which is not the default, a change
asked for in Splunk is made in Sentinel. Take the incident's row from the lookup, write what you want
over it, and pass it to the macro:

```
| inputlookup siembiosis_incidents where number=42
| eval status="Closed", classification="BenignPositive", classification_reason="SuspiciousButExpected"
| `siembiosis_incidents_change`
```

`status`, `classification`, `classification_reason`, `severity` and `owner` can be changed, and an owner is
a sign-in name, or nothing for nobody. The macro answers with what was asked for, or with why nothing
was: a closed incident needs a classification, and a status has to be one Sentinel has.

The lookup of incidents does not change yet: it says what Sentinel says. The change is kept in a second
lookup, and shows in the first once Sentinel has made it and sent it back. Here that took between
four and eight minutes from the asking:

```
| inputlookup siembiosis_incident_changes
```

| `state` | What it means |
| --- | --- |
| `waiting` | Kept, and not sent yet. The search **SIEMbiosis: send changes to Microsoft Sentinel** sends it within five minutes |
| `sent` | Sent, and Sentinel has not sent the incident back with the change yet. It is sent again after twenty minutes, three times in all |
| `done` | The lookup of incidents says what was asked for |
| `overtaken` | Somebody changed the incident in Sentinel after Splunk last heard, and that change stands. Ask again if yours is still wanted |
| `replaced` | A later change was asked of the same incident before this one was made |
| `gave up` | Sent three times, and never shown. The Logic App's run history says why |

Each row also holds what was asked for, what the lookup said of the incident at the time in the fields
that begin `was_`, and who asked and when.

Only an admin can ask until the Splunk team says otherwise: whoever can write the lookup of changes can
change an incident in Sentinel. To let a role of analysts ask, give it write on
`collections/siembiosis_incident_changes` in the app's `local.meta`. The search that sends has no
address and no schedule until [04-to-sentinel](../04-to-sentinel/README.md#changes-to-incidents) is
applied with `sync_back` and the Splunk team switches it on, so without that a change is kept and goes
nowhere.

[Sync](../../docs/design.md#sync) says what is not built.

## A new certificate

A certificate expires, and the app registration holds two so that changing one has no gap. Splunk can
sign in with either.

1. Whoever runs Splunk makes a new pair and gives you the certificate. On the server `02-splunk` builds,
   `./ldo-siem certificate new` makes it, and keeps the pair in use beside it.
2. `./ldo-siem certificate rotate splunk.crt.pem` adds it beside the old one and applies. With no file
   it takes the test server's.
3. The Splunk team changes the add-ons' account over to the new pair, when it suits them. So does
   anybody who runs Vector with the old one.
4. `./ldo-siem certificate retire` takes the older certificate away, and applies. From then on it is
   refused.

`./ldo-siem certificate list` shows what is held, the day each expires, and whether the app registration
has it. A file with a private key in it is refused: only the certificate leaves Splunk.

Where [05-observability](../05-observability/README.md) is applied, both commands apply it too. Its alert
names a certificate from 30 days before its last day until it is retired.

## Settings

| Variable | Default | Use |
| --- | --- | --- |
| `splunk_certificate`, `splunk_second_certificate` | none | The public certificates, as PEM text. `./ldo-siem certificate rotate` keeps them. Nothing can sign in as the app without one. |
| `event_hub_public_network_access_enabled` | `true` | `false` leaves only private endpoints and Microsoft's trusted services. Defender's events and the Sentinel tables still arrive. |
| `event_hub_retention_days` | `7` | How long a hub keeps an event, and so how long Splunk can be down without losing one. |
| `sentinel_tables` | none | The Sentinel tables to send. A table Splunk writes to is refused. |
| `private_endpoint` | none | The subnet and network Splunk reaches the hubs from, for a Splunk of your own. |
| `test_server_enabled` | `false` | `true` when `02-splunk` is applied here. Its server gets the private endpoint, in that stack's network. |
| `event_hub_keys_enabled` | `false` | Turns the namespace's shared keys on. Splunk never needs them. |
| `defender_storage_enabled` | `false` | A storage account for Defender to stream to instead. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The names and the region. Keep them the same in every stack: that is how the stacks find each other. |

[The design](../../docs/design.md#microsoft-to-splunk) says how each route works, and what is still to
prove.
