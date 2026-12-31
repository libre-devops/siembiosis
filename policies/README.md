# Policies

The policies in this folder define the boundaries between Microsoft's cloud and Splunk as rules for a Terraform
plan. They are written as [Terraform policy](https://developer.hashicorp.com/terraform/policy), and HCP
Terraform or Terraform Enterprise evaluates them against a plan
([Where the policies run](#where-the-policies-run)). The design's
[connection model](../docs/design.md#connection-model) describes the boundaries. Each policy states
what a plan must not do to one of them, regardless of the module or resource block that declares the
resource.

Every policy is advisory: a run that violates one produces a warning and continues. The policies follow
the Libre DevOps
[Terraform policy standards](https://libredevops.org/docs/documents/terraform-policy-standards).

## No inbound access to Splunk's network

[siembiosis_way_in.policy.hcl](siembiosis_way_in.policy.hcl). Every connection is outbound from
Splunk's network, so the network that contains Splunk accepts no inbound traffic from the internet.

| Policy | Evaluates | Requires |
| --- | --- | --- |
| `siembiosis_nothing_in_from_the_internet` | Each `azurerm_network_security_rule` that allows inbound traffic | A source that is a known network: not `*`, not `Internet`, and no range that ends in `/0`, on any port |
| `siembiosis_no_public_address` | Each `azurerm_network_interface` | No `public_ip_address_id` in any `ip_configuration` |

## Read-only access to what Splunk pulls

[siembiosis_pull.policy.hcl](siembiosis_pull.policy.hcl). Microsoft's own services write to the event
hubs. Splunk reads the hubs and reads incidents from Microsoft Graph, and a table that Splunk wrote is
never exported back to it.

| Policy | Evaluates | Requires |
| --- | --- | --- |
| `siembiosis_hubs_are_only_read` | Each `azurerm_role_assignment` | Neither `Azure Event Hubs Data Owner` nor `Azure Event Hubs Data Sender`, by name or by id |
| `siembiosis_hubs_are_read_at_the_hub` | Each assignment of `Azure Event Hubs Data Receiver` | A `scope` that is an event hub or its namespace, and nothing wider |
| `siembiosis_microsoft_is_read_and_not_changed` | Each `azuread_app_role_assignment` | Neither `SecurityIncident.ReadWrite.All` nor `SecurityAlert.ReadWrite.All` |
| `siembiosis_no_table_splunk_wrote_is_sent_back` | Each `azurerm_log_analytics_data_export_rule` | No table in `table_names` that begins with `Splunk`, which is the first rule against [loops](../docs/design.md#loop-prevention) |

## Restricted access to what Splunk pushes to

[siembiosis_push.policy.hcl](siembiosis_push.policy.hcl). A Logic App accepts calls from Splunk only,
an identity that writes to Microsoft Sentinel may write to one data collection rule and nothing else,
and the role that changes incidents may change incidents and nothing else.

| Policy | Evaluates | Requires |
| --- | --- | --- |
| `siembiosis_alert_callers_are_listed` | Each `Microsoft.Logic/workflows` declared with `azapi_resource` that has a request trigger | `accessControl.triggers.allowedCallerIpAddresses`, set |
| `siembiosis_alert_callers_are_not_everyone` | The same | No `addressRange` there that ends in `/0` |
| `siembiosis_writers_write_to_one_rule` | Each assignment of `Monitoring Metrics Publisher` | A `scope` that is one data collection rule, and nothing wider |
| `siembiosis_incident_role_changes_incidents_alone` | Each `azurerm_role_definition` with a Microsoft Sentinel action | `Microsoft.SecurityInsights/incidents/read` and `.../write` in `actions`, nothing else there, and no `data_actions` |

## Where the policies run

`just policy` validates the policies themselves, and CI runs the same check. It covers their format,
the Libre DevOps rules, the attributes they read against each provider's schema at both ends of its
version range, their [tests](../tests/policies), and a check that a test fails when any single
condition or filter is removed. It requires
[tfpolicy](https://developer.hashicorp.com/terraform/policy/install) and authenticates to nothing.

Neither evaluates a plan. That requires HCP Terraform or Terraform Enterprise, with this folder in a
policy set on the workspaces the stacks run in. Point the policy set at a repository of your own,
because a set follows a branch. Without a policy set, the same boundaries are still held in three other
ways: by each stack's variable validation, by its `terraform test`, and because the stacks are the only
thing that deploys the estate.

The Libre DevOps modules that the stacks are built from carry policies of their own, for their own
secure defaults, in each module's `policies` folder. Those policies can share a folder with these:
every name here begins with `siembiosis_`, and no file here declares an input or a file-level local.

## Limitations

The policies do not evaluate:

- A rule declared inline in an `azurerm_network_security_group`, which is why the stacks declare none
  there.
- Anything Terraform does not create: the Bastion that
  [06-splunk-addons](../stacks/06-splunk-addons/README.md) opens for the duration of an apply, Defender's
  streaming setting, and what the Splunk team configures in Splunk.
- An id that is not known until the apply, such as that of a hub or a rule created in the same plan.
  HCP Terraform evaluates those after the apply.

## Changing a policy

A policy changes in the same pull request that moves its boundary. For example, a change that gave
Splunk's app registration write access to Microsoft's incidents would change
`siembiosis_microsoft_is_read_and_not_changed` with it. Raise an enforcement level from `advisory` in a
separate pull request, with the policy named in its title.

Each test file contains the resources the stacks deploy, a resource the policy must not flag, and one
resource for each violation with nothing else wrong. Run `just policy` before you push.
