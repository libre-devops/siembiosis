# Policies

SIEMbiosis's boundaries, written as [Terraform policy](https://developer.hashicorp.com/terraform/policy).
[Push, pull and sync](../docs/design.md#push-pull-and-sync) says what the boundaries are. These say what a
plan must not do to them, whichever module or resource block the resource comes from.

Every policy is advisory: a run that breaks one warns and goes on. They follow the Libre DevOps
[Terraform policy standards](https://libredevops.org/docs/documents/terraform-policy-standards).

## A way out and no way in

[siembiosis_way_in.policy.hcl](siembiosis_way_in.policy.hcl). Splunk's side opens every connection, so
the network Splunk is in takes no call from the internet.

| Policy | It judges | It asks for |
| --- | --- | --- |
| `siembiosis_nothing_in_from_the_internet` | Each `azurerm_network_security_rule` that lets traffic in | A source that is a network you know: not `*`, not `Internet`, and no range that ends in `/0`, on any port |
| `siembiosis_no_public_address` | Each `azurerm_network_interface` | No `public_ip_address_id` in any `ip_configuration` |

## What Splunk pulls, it only reads

[siembiosis_pull.policy.hcl](siembiosis_pull.policy.hcl). Microsoft's own services write to the event
hubs. Splunk reads them, reads incidents from Microsoft Graph, and is never sent what it wrote itself.

| Policy | It judges | It asks for |
| --- | --- | --- |
| `siembiosis_hubs_are_only_read` | Each `azurerm_role_assignment` | Neither `Azure Event Hubs Data Owner` nor `Azure Event Hubs Data Sender`, by name or by id |
| `siembiosis_hubs_are_read_at_the_hub` | Each assignment of `Azure Event Hubs Data Receiver` | A `scope` that is an event hub or its namespace, and nothing wider |
| `siembiosis_microsoft_is_read_and_not_changed` | Each `azuread_app_role_assignment` | Neither `SecurityIncident.ReadWrite.All` nor `SecurityAlert.ReadWrite.All` |
| `siembiosis_no_table_splunk_wrote_is_sent_back` | Each `azurerm_log_analytics_data_export_rule` | No table in `table_names` that begins with `Splunk`, which is the first rule against [loops](../docs/design.md#no-loops) |

## What Splunk pushes to is closed to everyone else

[siembiosis_push.policy.hcl](siembiosis_push.policy.hcl). The Logic App takes calls from Splunk alone, and
what writes to Microsoft Sentinel may write to one rule and no more.

| Policy | It judges | It asks for |
| --- | --- | --- |
| `siembiosis_alert_callers_are_listed` | Each `Microsoft.Logic/workflows` written with `azapi_resource` that something calls | `accessControl.triggers.allowedCallerIpAddresses`, set |
| `siembiosis_alert_callers_are_not_everyone` | The same | No `addressRange` there that ends in `/0` |
| `siembiosis_writers_write_to_one_rule` | Each assignment of `Monitoring Metrics Publisher` | A `scope` that is one data collection rule, and nothing wider |
| `siembiosis_incident_role_changes_incidents_alone` | Each `azurerm_role_definition` that names Microsoft Sentinel | `Microsoft.SecurityInsights/incidents/read` and `.../write` in `actions`, nothing else there, and no `data_actions` |

## Where they run

`just policy` checks the policies themselves, and so does CI: their format, the Libre DevOps rules, the
attributes they read against each provider's schema at both ends of its range, their
[tests](../tests/policies), and proof that a test fails when any one condition or filter is taken away.
It needs [tfpolicy](https://developer.hashicorp.com/terraform/policy/install) and signs in to nothing.

Neither judges a plan. That takes HCP Terraform or Terraform Enterprise, with this folder in a policy
set on the workspaces the stacks run in. Point the set at a repository of your own, since a set follows
a branch. Without one, the same boundaries are still held three other ways: by each stack's variable
validation, by its `terraform test`, and by the stacks being the only thing that builds the estate.

The Libre DevOps modules the stacks are built from carry policies of their own, for their own secure
defaults, in each module's `policies` folder. They can sit in one folder with these: every name here
begins with `siembiosis_`, and no file here declares an input or a file-level local.

## What they cannot see

- A rule written inside an `azurerm_network_security_group`, which is why the stacks write none there.
- Anything Terraform does not make: the Bastion [06-splunk-addons](../stacks/06-splunk-addons/README.md)
  opens for the length of an apply, Defender's streaming setting, and what the Splunk team sets in Splunk.
- An id that is not known until the apply, such as a hub or a rule made in the same plan. HCP Terraform
  judges those after the apply.

## Changing one

A policy changes in the pull request that moves its boundary. When sync is built, a Splunk that leads
has to change Microsoft's incidents, and `siembiosis_microsoft_is_read_and_not_changed` changes with it.
Raise a level from `advisory` in a pull request of its own, with the policy named in its title.

Each test file has what the stacks build, something the policy must leave alone, and one resource for
each fault with nothing else wrong. Run `just policy` before you push.
