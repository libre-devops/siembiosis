# 03-to-splunk

Everything that goes from Microsoft to Splunk. The Defender half is built: incidents, and raw Defender
events. The Sentinel tables are still to come.

## What it deploys

| What | Module | Notes |
| --- | --- | --- |
| Resource group `rg-<short>-<loc>-<env>-003` | `libre-devops/rg/azurerm` | Holds everything below but the app registration. |
| App registration `sp-<short>-<loc>-<env>-splunk` | `libre-devops/service-principal/azuread` | Splunk signs in as this, with a certificate. It has `SecurityIncident.Read.All` and nothing else. |
| Event Hubs namespace, with the hub `defender` | `libre-devops/event-hubs/azurerm` | Shared keys off. Splunk has a consumer group of its own. |
| `Azure Event Hubs Data Receiver` on that hub | `libre-devops/role-assignment/azurerm` | For the app registration. |
| A private endpoint to the hub | `libre-devops/private-endpoint/azurerm` | Only with `private_endpoint`. |
| A storage account for Defender | `libre-devops/storage-account/azurerm` | Only with `defender_storage_enabled`. |

The app registration and its permission need a role that can consent for the whole tenant, such as
Privileged Role Administrator.

## Use it

**1. Get Splunk's public certificate.** Whoever runs Splunk makes the pair, keeps the private key and
gives you the certificate. For the server `02-splunk` builds, `just certificate` prints it.

```sh
export TF_VAR_splunk_certificate="$(just certificate)"
just apply to-splunk
```

**2. Turn on Defender's stream.** It is a setting of the tenant, so it is not in Terraform. Sign in with
`az login` as a Security Administrator who is also a Contributor on the namespace. The
`defender_stream_target` output holds the id.

```sh
python3 scripts/defender_stream.py set --name siembiosis \
  --event-hub-namespace-id <id> --event-hub defender
```

**3. See what reaches the hub** before Splunk has anything to do with it. You need
`Azure Event Hubs Data Receiver` yourself for this.

```sh
python3 -m pip install azure-eventhub azure-identity
python3 scripts/read_hub.py --namespace <namespace>.servicebus.windows.net --hub defender
```

**4. Give the Splunk team** the `splunk_settings` output. In the Splunk Add-on for Microsoft Security
they add an account with their certificate, a Microsoft 365 Defender Incidents input, and a Microsoft
Defender Event Hub input.

To stop the stream, run `python3 scripts/defender_stream.py remove --name siembiosis`. Do that before
you destroy the stack: Defender keeps the setting when its hub is gone.

## Settings

| Variable | Default | Use |
| --- | --- | --- |
| `splunk_certificate` | none | The public certificate, as PEM text. Nothing can sign in as the app without it. |
| `event_hub_public_network_access_enabled` | `true` | `false` leaves only private endpoints and Microsoft's trusted services. |
| `private_endpoint` | none | The subnet and network Splunk reaches the hub from. `02-splunk` has an output for it. |
| `event_hub_keys_enabled` | `false` | Turns the namespace's shared keys on. Splunk never needs them. |
| `defender_storage_enabled` | `false` | A storage account for Defender to stream to instead. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The names and the region. |

[The design](../../docs/design.md#microsoft-to-splunk) says how each route works, and what is still to
prove.
