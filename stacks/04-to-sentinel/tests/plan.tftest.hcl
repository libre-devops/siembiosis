# Plans the alert route with every provider mocked: no Azure sign-in and nothing created.

mock_provider "azapi" {}
mock_provider "azurerm" {}

override_data {
  target = data.azurerm_log_analytics_workspace.sentinel
  values = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001/providers/Microsoft.OperationalInsights/workspaces/log-sym-uks-default-001" }
}

override_data {
  target = data.azurerm_monitor_data_collection_endpoint.alerts
  values = { logs_ingestion_endpoint = "https://dce-sym-uks-default-001-abcd.uksouth-1.ingest.monitor.azure.com" }
}

# The columns are 01-platform's, which its own tests hold to the same list.
override_data {
  target = data.azurerm_monitor_data_collection_rule.alerts
  values = {
    id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001/providers/Microsoft.Insights/dataCollectionRules/dcr-sym-uks-default-001"
    immutable_id = "dcr-0123456789abcdef0123456789abcdef"
    stream_declaration = [{
      stream_name = "Custom-SplunkAlerts_CL"
      column = [
        { name = "app", type = "string" }, { name = "owner", type = "string" },
        { name = "received", type = "datetime" }, { name = "result", type = "dynamic" },
        { name = "results_link", type = "string" }, { name = "run_id", type = "string" },
        { name = "search_name", type = "string" }, { name = "sid", type = "string" },
      ]
    }]
  }
}

run "the_logic_app_carries_the_alert_and_changes_nothing" {
  command = plan

  assert {
    condition     = local.logs_ingestion_uri == "https://dce-sym-uks-default-001-abcd.uksouth-1.ingest.monitor.azure.com/dataCollectionRules/dcr-0123456789abcdef0123456789abcdef/streams/Custom-SplunkAlerts_CL?api-version=2023-01-01"
    error_message = "The alert goes to the endpoint, rule and stream 01-platform built."
  }

  assert {
    condition = alltrue([
      for name in ["sid", "search_name", "app", "owner", "results_link", "result"] :
      jsondecode(local.definition).actions.Write_the_alert.inputs.body[0][name] == "@triggerBody()?['${name}']"
    ])
    error_message = "Each of Splunk's properties is passed on under its own name, as it came."
  }

  assert {
    condition     = jsondecode(local.definition).actions.Write_the_alert.inputs.authentication == { type = "ManagedServiceIdentity", audience = "https://monitor.azure.com" }
    error_message = "The Logic App writes as its own identity, with no secret."
  }

  assert {
    condition     = keys(jsondecode(local.definition).triggers) == ["When_a_Splunk_alert_fires"]
    error_message = "`just webhook` asks for the address of the trigger by this name."
  }
}

run "the_sample_is_what_the_trigger_takes" {
  command = plan

  assert {
    condition     = toset(keys(jsondecode(file("../../tests/samples/splunk-webhook.json")))) == toset(keys(jsondecode(local.definition).triggers.When_a_Splunk_alert_fires.inputs.schema.properties))
    error_message = "The sample alert has the six properties Splunk's webhook sends."
  }

  # Splunk's own example has no search name.
  assert {
    condition     = contains(jsondecode(local.definition).triggers.When_a_Splunk_alert_fires.inputs.schema.properties.search_name.type, "null")
    error_message = "Splunk sends null for a search with no name, and such an alert is still an alert."
  }
}

run "nobody_may_call_until_splunk_s_addresses_are_given" {
  command = plan

  assert {
    condition     = length(local.callers) == 0
    error_message = "An empty list shuts out every caller but another Logic App."
  }
}

run "one_address_becomes_a_range_of_one" {
  command = plan

  variables {
    splunk_ip_addresses = ["203.0.113.10", "198.51.100.0/28"]
  }

  assert {
    condition     = local.callers == ["203.0.113.10/32", "198.51.100.0/28"]
    error_message = "Azure takes ranges only."
  }
}

run "the_whole_internet_is_refused" {
  command = plan

  variables {
    splunk_ip_addresses = ["0.0.0.0/0"]
  }

  expect_failures = [var.splunk_ip_addresses]
}

run "a_name_is_not_an_address" {
  command = plan

  variables {
    splunk_ip_addresses = ["splunk.example.com"]
  }

  expect_failures = [var.splunk_ip_addresses]
}

run "a_rule_for_each_alert_and_one_for_the_alerts_that_never_arrive" {
  command = plan

  assert {
    condition     = toset(keys(module.analytics_rules.nrt_alert_rules)) == toset(["Splunk alert"]) && toset(keys(module.analytics_rules.scheduled_alert_rules)) == toset(["Splunk alert not written"])
    error_message = "One rule raises the incidents, and one says when an alert was lost."
  }

  # The rule names its alerts, and the query passes over a result that quotes that name.
  assert {
    condition     = strcontains(local.alert_query, "!contains_cs \"\\\"${local.alert_name_prefix}\"")
    error_message = "Without this, an incident Splunk reads back could raise the next one, for ever."
  }

  assert {
    condition     = strcontains(local.not_written_query, "resource_workflowName_s =~ \"logic-sym-uks-default-004\"")
    error_message = "The second rule watches this Logic App and no other in the workspace."
  }
}

# A rule from an older version of the repository would drop what it does not know, without a word.
run "a_rule_that_takes_something_else_is_refused" {
  command = plan

  override_data {
    target = data.azurerm_monitor_data_collection_rule.alerts
    values = {
      immutable_id       = "dcr-0123456789abcdef0123456789abcdef"
      stream_declaration = [{ stream_name = "Custom-SplunkAlerts_CL", column = [{ name = "sid", type = "string" }] }]
    }
  }

  expect_failures = [data.azurerm_monitor_data_collection_rule.alerts]
}
