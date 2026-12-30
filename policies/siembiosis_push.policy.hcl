# SIEMbiosis's third boundary: what Splunk pushes to takes calls from Splunk and from nobody else, what
# writes to Microsoft Sentinel may write to one rule and no more, and what changes an incident as Splunk
# asks may change incidents and nothing else. In an HCP Terraform or Terraform Enterprise policy set these
# check every Microsoft.Logic/workflows written with azapi_resource, every role assignment and every
# custom role in a plan, whichever module or resource block it comes from.
policy {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 5.5.0, < 6.0.0"
    }
    azapi = {
      source  = "Azure/azapi"
      version = ">= 2.11.0, < 3.0.0"
    }
  }
}

resource_policy "azapi_resource" "siembiosis_alert_callers_are_listed" {
  enforcement_level = "advisory"

  # Only a Logic App that something calls. Azure compares resource types without case.
  filter = core::startswith(core::lower(attrs.type), "microsoft.logic/workflows@") ? core::anytrue([
    for name, trigger in core::try(attrs.body.properties.definition.triggers, {}) : core::try(core::lower(trigger.type), "") == "request"
  ]) : false

  enforce {
    condition     = core::try(attrs.body.properties.accessControl.triggers.allowedCallerIpAddresses != null, false)
    error_message = "Set accessControl.triggers.allowedCallerIpAddresses to the addresses Splunk calls from, which in the Libre DevOps logic-app-workflow module is access_control.trigger.allowed_ips. Left out, anybody who learns the signed address can raise an incident."
  }
}

resource_policy "azapi_resource" "siembiosis_alert_callers_are_not_everyone" {
  enforcement_level = "advisory"

  filter = core::startswith(core::lower(attrs.type), "microsoft.logic/workflows@") ? core::anytrue([
    for name, trigger in core::try(attrs.body.properties.definition.triggers, {}) : core::try(core::lower(trigger.type), "") == "request"
  ]) : false

  locals {
    listed = core::try(attrs.body.properties.accessControl.triggers.allowedCallerIpAddresses != null, false)
    # A caller with no range is read as everyone, which fails.
    ranges = local.listed ? [for caller in attrs.body.properties.accessControl.triggers.allowedCallerIpAddresses : core::try(caller.addressRange, "0.0.0.0/0")] : []
  }

  enforce {
    condition     = core::anytrue([for range in local.ranges : core::endswith(range, "/0")]) == false
    error_message = "Give each addressRange in accessControl.triggers.allowedCallerIpAddresses as an address or a network Splunk calls from. A range that ends in /0 is every address there is."
  }
}

resource_policy "azurerm_role_assignment" "siembiosis_writers_write_to_one_rule" {
  enforcement_level = "advisory"

  # Only Monitoring Metrics Publisher, by name or by the id it has in every tenant.
  filter = core::anytrue([
    attrs.role_definition_name != null ? core::lower(attrs.role_definition_name) == "monitoring metrics publisher" : false,
    attrs.role_definition_id != null ? core::endswith(core::lower(attrs.role_definition_id), "3913510d-42f4-4e42-8a64-420c390055eb") : false,
  ])

  enforce {
    # The id of a rule made in the same plan is not known until it is applied, so a new one is judged
    # after the apply.
    condition     = core::contains_substring(core::lower(attrs.scope), "/providers/microsoft.insights/datacollectionrules/")
    error_message = "Set scope to one data collection rule, not to a resource group or a subscription, so that what sends Splunk's alerts or events can write to that rule's table and nothing else."
  }
}

resource_policy "azurerm_role_definition" "siembiosis_incident_role_changes_incidents_alone" {
  enforcement_level = "advisory"

  locals {
    # Azure compares actions without case. A role with no permissions block has none.
    actions = [for action in core::try(attrs.permissions[0].actions, []) : core::lower(action)]
    data    = core::try(attrs.permissions[0].data_actions, [])
    allowed = ["microsoft.securityinsights/incidents/read", "microsoft.securityinsights/incidents/write"]
  }

  # Only a custom role that names Microsoft Sentinel. Any other role is not this policy's business.
  filter = core::anytrue([for action in local.actions : core::startswith(action, "microsoft.securityinsights/")])

  enforce {
    condition     = core::alltrue([for action in local.actions : core::contains(local.allowed, action)]) && core::anytrue([for action in local.data : true]) == false
    error_message = "Set permissions.actions to Microsoft.SecurityInsights/incidents/read and Microsoft.SecurityInsights/incidents/write and nothing else, with no data_actions. What changes an incident as Splunk asks must not be able to read tables, run playbooks, change rules or delete incidents, and a wildcard lets it."
  }
}
