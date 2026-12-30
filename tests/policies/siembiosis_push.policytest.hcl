policytest {
  targets = ["siembiosis_push.policy.hcl"]
}

locals {
  workflow     = "Microsoft.Logic/workflows@2019-05-01"
  subscription = "/subscriptions/00000000-0000-0000-0000-000000000000"
  roles        = "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Authorization/roleDefinitions"
  group        = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-dev-001"
  rule         = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-dev-001/providers/Microsoft.Insights/dataCollectionRules/dcr-sym-uks-dev-001"
}

# What 04-to-sentinel builds: Splunk's webhook calls it, from Splunk's address alone.
resource "azapi_resource" "called_from_splunks_address" {
  attrs = {
    type = local.workflow
    body = {
      properties = {
        definition    = { triggers = { When_Splunk_sends_an_alert = { type = "Request", kind = "Http" } } }
        accessControl = { triggers = { allowedCallerIpAddresses = [{ addressRange = "203.0.113.10/32" }] } }
      }
    }
  }
}

# An empty list lets in other Logic Apps and nothing else, which is closed enough.
resource "azapi_resource" "called_by_other_logic_apps_alone" {
  attrs = {
    type = local.workflow
    body = {
      properties = {
        definition    = { triggers = { When_called = { type = "Request", kind = "Http" } } }
        accessControl = { triggers = { allowedCallerIpAddresses = [] } }
      }
    }
  }
}

# Nothing calls a Logic App that runs on a timer, so it has no callers to list.
resource "azapi_resource" "runs_on_a_timer" {
  attrs = {
    type = local.workflow
    body = {
      properties = {
        definition = { triggers = { Recurrence_daily = { type = "Recurrence" } } }
      }
    }
  }
}

# Nothing calls this one either, so the range it names lets nobody in.
resource "azapi_resource" "runs_on_a_timer_and_names_every_address" {
  attrs = {
    type = local.workflow
    body = {
      properties = {
        definition    = { triggers = { Recurrence_daily = { type = "Recurrence" } } }
        accessControl = { triggers = { allowedCallerIpAddresses = [{ addressRange = "0.0.0.0/0" }] } }
      }
    }
  }
}

# Something that is not a Logic App is not this policy's business.
resource "azapi_resource" "not_a_logic_app" {
  attrs = {
    type = "Microsoft.Insights/dataCollectionEndpoints@2023-03-11"
    body = {
      properties = {
        definition = { triggers = { Looks_like_one = { type = "Request" } } }
      }
    }
  }
}

resource "azapi_resource" "callers_left_out" {
  expect_failure = true
  attrs = {
    type = local.workflow
    body = {
      properties = {
        definition = { triggers = { When_Splunk_sends_an_alert = { type = "Request", kind = "Http" } } }
      }
    }
  }
}

resource "azapi_resource" "called_from_every_address" {
  expect_failure = true
  attrs = {
    type = local.workflow
    body = {
      properties = {
        definition    = { triggers = { When_Splunk_sends_an_alert = { type = "Request", kind = "Http" } } }
        accessControl = { triggers = { allowedCallerIpAddresses = [{ addressRange = "203.0.113.10/32" }, { addressRange = "0.0.0.0/0" }] } }
      }
    }
  }
}

resource "azapi_resource" "a_caller_with_no_range" {
  expect_failure = true
  attrs = {
    type = local.workflow
    body = {
      properties = {
        definition    = { triggers = { When_Splunk_sends_an_alert = { type = "Request", kind = "Http" } } }
        accessControl = { triggers = { allowedCallerIpAddresses = [{ name = "splunk" }] } }
      }
    }
  }
}

# What 04-to-sentinel builds: the Logic App may write to the alerts' rule.
resource "azurerm_role_assignment" "the_logic_app_writes_to_one_rule" {
  attrs = {
    role_definition_name = "Monitoring Metrics Publisher"
    role_definition_id   = null
    scope                = local.rule
  }
}

resource "azurerm_role_assignment" "a_sender_writes_to_one_rule_by_role_id" {
  attrs = {
    role_definition_name = null
    role_definition_id   = "${local.roles}/3913510d-42f4-4e42-8a64-420c390055eb"
    scope                = local.rule
  }
}

# Another role on a resource group is not this policy's business.
resource "azurerm_role_assignment" "reader_on_the_resource_group" {
  attrs = {
    role_definition_name = "Reader"
    role_definition_id   = null
    scope                = local.group
  }
}

resource "azurerm_role_assignment" "a_sender_writes_to_every_rule_in_the_resource_group" {
  expect_failure = true
  attrs = {
    role_definition_name = "Monitoring Metrics Publisher"
    role_definition_id   = null
    scope                = local.group
  }
}

resource "azurerm_role_assignment" "a_sender_writes_to_every_rule_in_the_subscription_by_role_id" {
  expect_failure = true
  attrs = {
    role_definition_name = null
    role_definition_id   = "${local.roles}/3913510D-42F4-4E42-8A64-420C390055EB"
    scope                = local.subscription
  }
}
