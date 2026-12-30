# Plans the alert route with every provider mocked: no Azure sign-in and nothing created.

mock_provider "azapi" {}
mock_provider "azuread" {}
mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = {
      subscription_id = "00000000-0000-0000-0000-000000000000"
      tenant_id       = "00000000-0000-0000-0000-000000000000"
      object_id       = "00000000-0000-0000-0000-000000000000"
    }
  }
}

override_data {
  target = data.azurerm_log_analytics_workspace.sentinel
  values = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001/providers/Microsoft.OperationalInsights/workspaces/log-sym-uks-default-001" }
}

override_data {
  target = data.azurerm_monitor_data_collection_endpoint.alerts
  values = {
    id                      = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001/providers/Microsoft.Insights/dataCollectionEndpoints/dce-sym-uks-default-001"
    logs_ingestion_endpoint = "https://dce-sym-uks-default-001-abcd.uksouth-1.ingest.monitor.azure.com"
  }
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
    error_message = "`ldo-siem webhook show` asks for the address of the trigger by this name."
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

  assert {
    condition     = length(data.azurerm_public_ip.test_server) == 0
    error_message = "02-splunk's address is not looked for unless test_server_enabled says it is there."
  }
}

# 02-splunk's address is found by the name that stack gives it, so nobody copies it across.
run "the_test_server_may_call" {
  command = plan

  variables {
    test_server_enabled = true
    splunk_ip_addresses = ["203.0.113.10"]
  }

  override_data {
    target = data.azurerm_public_ip.test_server
    values = { ip_address = "198.51.100.20" }
  }

  assert {
    condition     = data.azurerm_public_ip.test_server[0].name == "pip-sym-uks-default-002" && data.azurerm_public_ip.test_server[0].resource_group_name == "rg-sym-uks-default-002"
    error_message = "The address is looked for under the names 02-splunk gives it."
  }

  assert {
    condition     = local.callers == ["203.0.113.10/32", "198.51.100.20/32"]
    error_message = "The test server's address joins the ones listed, as a range of one."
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

  # The query knows an incident Splunk read back by its address in Defender, and by the name this rule gave
  # it. Defender renames an incident when alerts from two searches meet in it, so it needs the address too.
  assert {
    condition     = strcontains(local.alert_query, "isempty(tostring(Result.incidentWebUrl))") && length(regexall("!startswith_cs \"${local.alert_name_prefix}\"", local.alert_query)) == 2
    error_message = "Without this, an incident Splunk reads back could raise the next one, for ever."
  }

  assert {
    condition     = !strcontains(local.alert_query, "tostring(Result) ")
    error_message = "Looking in every field lets an attacker hide an alert by putting the name in one they control."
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

# --- Raw events ------------------------------------------------------------------------------------

run "the_agent_is_given_a_folder_for_every_month" {
  command = plan

  assert {
    condition     = local.event_files["2026"][0] == "/var/siembiosis/events/year=2026/month=01/*/*.ndjson" && local.event_files["2035"][11] == "/var/siembiosis/events/year=2035/month=12/*/*.ndjson"
    error_message = "Ten years, a month at a time, with a wildcard only for the day and the file."
  }

  assert {
    condition     = length(local.event_files) <= 10 && alltrue([for files in values(local.event_files) : length(files) == 12])
    error_message = "Azure refuses a rule with more than ten sources, and a source with more than 20 patterns."
  }

  assert {
    condition     = length(module.vector_writes_events) == 0 && length(module.events_rule.data_collection_rule_association_ids) == 0
    error_message = "No server reads the rule and nobody may post to it until you say who."
  }

  assert {
    condition     = local.resource_group_name == "rg-sym-uks-default-004" && local.events_rule_name == "dcr-sym-uks-default-004"
    error_message = "02-splunk makes the rule's id from these names, for the agent on its server."
  }

  assert {
    condition     = toset(keys(module.diagnostics.diagnostic_setting_names)) == toset(["events-rule"])
    error_message = "The rule's errors go to the workspace, where 05-observability looks for a row it refused."
  }
}

run "a_folder_on_windows" {
  command = plan

  variables {
    splunk_events_folder = "D:\\siembiosis\\events"
  }

  assert {
    condition     = local.event_files["2026"][0] == "D:\\siembiosis\\events\\year=2026\\month=01\\*\\*.ndjson"
    error_message = "A Windows path keeps its own separators all the way down."
  }
}

run "a_folder_with_a_wildcard_is_refused" {
  command = plan

  variables {
    splunk_events_folder = "/var/*/events"
  }

  expect_failures = [var.splunk_events_folder]
}

run "a_folder_that_is_not_a_full_path_is_refused" {
  command = plan

  variables {
    splunk_events_folder = "siembiosis/events"
  }

  expect_failures = [var.splunk_events_folder]
}

run "a_server_with_azure_arc_and_one_in_azure" {
  command = plan

  variables {
    splunk_server_ids = {
      hf01 = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-splunk/providers/Microsoft.HybridCompute/machines/hf01"
      hf02 = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-splunk/providers/Microsoft.Compute/virtualMachines/hf02"
    }
  }

  assert {
    condition     = toset(keys(module.events_rule.data_collection_rule_association_ids)) == toset(["dcra-splunk-events-hf01", "dcra-splunk-events-hf02"])
    error_message = "Each server is told to fetch the rule."
  }
}

run "something_that_is_not_a_server_is_refused" {
  command = plan

  variables {
    splunk_server_ids = { hf01 = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-splunk" }
  }

  expect_failures = [var.splunk_server_ids]
}

run "vector_may_post_events_and_nothing_else" {
  command = plan

  variables {
    vector_identity = { client_id = "00000000-0000-0000-0000-000000000004", object_id = "00000000-0000-0000-0000-000000000005" }
  }

  assert {
    condition     = length(module.vector_writes_events) == 1
    error_message = "Vector's identity gets the one role on the one rule."
  }

  assert {
    condition     = length(data.azuread_service_principal.splunk) == 0 && local.vector_identity.object_id == "00000000-0000-0000-0000-000000000005" && output.vector_settings.client_id == "00000000-0000-0000-0000-000000000004"
    error_message = "An app registration of your own is used as it is given, and 03-to-splunk's is not looked for."
  }

  # Vector stops at a setting it cannot find.
  assert {
    condition     = toset(regexall("SECRET\\[siembiosis\\.([a-z_]+)\\]", file("splunk-server/vector.yaml"))[*][0]) == toset(keys(output.vector_settings))
    error_message = "The output holds each setting vector.yaml reads, and nothing it does not."
  }
}

# 03-to-splunk's app registration is found by the name that stack gives it, so nobody copies its ids across.
run "vector_signs_in_as_the_app_registration_splunk_has" {
  command = plan

  variables {
    vector_identity = {}
  }

  override_data {
    target = data.azuread_service_principal.splunk
    values = { client_id = "00000000-0000-0000-0000-000000000006", object_id = "00000000-0000-0000-0000-000000000007" }
  }

  assert {
    condition     = data.azuread_service_principal.splunk[0].display_name == "sp-sym-uks-default-splunk"
    error_message = "The app registration is looked for under the name 03-to-splunk gives it."
  }

  assert {
    condition     = length(module.vector_writes_events) == 1 && local.vector_identity.object_id == "00000000-0000-0000-0000-000000000007"
    error_message = "The one that was found gets the one role on the one rule."
  }

  assert {
    condition     = output.vector_settings.client_id == "00000000-0000-0000-0000-000000000006" && output.vector_settings.certificate == "/etc/vector/siembiosis.pfx"
    error_message = "Vector's settings name the app registration that was found, and where its certificate is kept."
  }
}

run "half_an_app_registration_is_refused" {
  command = plan

  variables {
    vector_identity = { client_id = "00000000-0000-0000-0000-000000000004" }
  }

  expect_failures = [var.vector_identity]
}

run "the_rule_fills_the_table_01_platform_makes" {
  command = plan

  # 01-platform's own tests hold the table to the same list.
  assert {
    condition     = toset(regexall("(?m)^    ([A-Za-z]+)(?: =|,?$)", local.event_transform_kql)[*][0]) == toset(["TimeGenerated", "EventTime", "SourceType", "Source", "HostName", "SplunkIndex", "Event", "Computer"])
    error_message = "Azure refuses a rule whose columns are not the table's."
  }

  assert {
    condition = alltrue([
      for line in split("\n", trimspace(file("../../tests/samples/splunk-events.ndjson"))) :
      alltrue([for name in keys(jsondecode(line)) : contains(keys(local.event_properties), name)])
    ])
    error_message = "The rule declares every property Splunk writes; one it does not know is dropped without a word."
  }
}
