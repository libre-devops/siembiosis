# Plans the platform with every provider mocked: no Azure sign-in and nothing created.

mock_provider "azurerm" {}
mock_provider "azapi" {}
mock_provider "time" {}

# The data collection module warns that its endpoint is public. That is the design, and only a
# warning in a plan, but a test counts it as a failure, so the module's outputs stand in for it.
override_module {
  target = module.data_collection
  outputs = {
    data_collection_endpoint_ids       = { "dce-sym-uks-default-001" = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001/providers/Microsoft.Insights/dataCollectionEndpoints/dce-sym-uks-default-001" }
    data_collection_endpoints          = { "dce-sym-uks-default-001" = { logs_ingestion_endpoint = "https://dce-sym-uks-default-001-abcd.uksouth-1.ingest.monitor.azure.com" } }
    data_collection_rule_ids           = { "dcr-sym-uks-default-001" = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001/providers/Microsoft.Insights/dataCollectionRules/dcr-sym-uks-default-001" }
    data_collection_rule_immutable_ids = { "dcr-sym-uks-default-001" = "dcr-0123456789abcdef0123456789abcdef" }
  }
}

run "one_workspace_and_its_diagnostics" {
  command = plan

  assert {
    condition     = toset(keys(module.log_analytics.workspace_ids)) == toset(["log-sym-uks-default-001"])
    error_message = "One workspace, the Sentinel one."
  }

  assert {
    condition     = toset(keys(module.diagnostics.diagnostic_setting_names)) == toset(["dcr", "sentinel-health", "workspace"])
    error_message = "The workspace, the data collection rule and Sentinel's own health log each go to the workspace, and nothing else is planned."
  }

  assert {
    condition     = output.logs_ingestion_uri == "https://dce-sym-uks-default-001-abcd.uksouth-1.ingest.monitor.azure.com/dataCollectionRules/dcr-0123456789abcdef0123456789abcdef/streams/Custom-SplunkAlerts_CL?api-version=2023-01-01"
    error_message = "The ingestion address names the endpoint, the rule and the stream."
  }
}

# A column of a type the table or the stream refuses, a name given twice or a missing TimeGenerated
# would fail only at apply.
run "the_alert_table_takes_what_splunk_sends" {
  command = plan

  assert {
    condition     = toset([for c in local.alert_columns : c.from]) == toset(["app", "owner", "received", "result", "results_link", "run_id", "search_name", "sid"])
    error_message = "The stream is the six properties Splunk's webhook sends, under Splunk's names, and the two the Logic App adds."
  }

  assert {
    condition     = length(distinct([for c in local.alert_columns : c.name])) == length(local.alert_columns)
    error_message = "A column is named once."
  }

  assert {
    condition     = alltrue([for c in local.alert_columns : contains(["string", "int", "long", "real", "boolean", "datetime", "dynamic"], c.type)])
    error_message = "A column's type is one both a workspace table and a stream take, in the stream's spelling."
  }

  assert {
    condition     = contains([for c in local.alert_columns : "${c.name} ${c.type}"], "TimeGenerated datetime")
    error_message = "Every table needs TimeGenerated."
  }

  assert {
    condition     = local.alert_transform_kql == "source | project TimeGenerated = received, SearchName = search_name, SearchId = sid, App = app, Owner = owner, ResultsLink = results_link, Result = result, RunId = run_id"
    error_message = "The transformation gives every column its value and passes nothing else through."
  }
}

run "the_event_table_takes_what_the_rule_sends" {
  command = plan

  # 04-to-sentinel's own tests hold its rule to the same list.
  assert {
    condition     = [for c in local.event_columns : "${c.name} ${c.type}"] == ["TimeGenerated datetime", "EventTime datetime", "SourceType string", "Source string", "HostName string", "SplunkIndex string", "Event string", "Computer string"]
    error_message = "The rule in 04-to-sentinel fills these columns, and Azure refuses a rule that names another."
  }
}

run "a_prefix_the_names_cannot_take" {
  command = plan

  variables {
    short = "Too-Long"
  }

  expect_failures = [var.short]
}
