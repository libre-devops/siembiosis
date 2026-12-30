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
  target = data.azurerm_resource_group.platform
  values = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001", name = "rg-sym-uks-default-001" }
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

  assert {
    condition     = strcontains(local.not_written_query, "ingestion_time() > ago(15m) and ingestion_time() <= now()")
    error_message = "Sentinel runs the rule five minutes after the period it queries, and now() is the end of that period. Without the upper bound, a log that arrives in those five minutes is reported by two runs."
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

# Microsoft Sentinel leads and Splunk follows, unless sync_back says both ways.
run "nothing_here_can_change_an_incident_until_sync_back_says_so" {
  command = plan

  assert {
    condition     = keys(module.logic_app.ids) == ["logic-sym-uks-default-004"]
    error_message = "The one Logic App is the one that takes alerts."
  }

  assert {
    condition     = length(module.logic_app_changes_incidents.role_definitions) == 0 && length(module.logic_app_changes_incidents.role_assignments) == 0
    error_message = "No role is made and none is given."
  }

  assert {
    condition     = output.incidents_logic_app_id == null && output.splunk_settings.incidents_webhook_allow_list == null
    error_message = "There is no second webhook to tell the Splunk team about."
  }
}

run "sync_back_builds_a_logic_app_that_changes_incidents_in_the_one_workspace" {
  command = plan

  variables {
    sync_back           = true
    splunk_ip_addresses = ["203.0.113.10"]
  }

  assert {
    condition     = toset(keys(module.logic_app.ids)) == toset(["logic-sym-uks-default-004", "logic-sym-uks-default-incidents-004"])
    error_message = "A second Logic App is built, under a name ldo-siem knows too."
  }

  assert {
    condition     = local.incidents_uri == "https://management.azure.com${data.azurerm_log_analytics_workspace.sentinel.id}/providers/Microsoft.SecurityInsights/incidents"
    error_message = "It is given the incidents of the workspace 01-platform built, and no other address."
  }

  assert {
    condition     = keys(module.logic_app_changes_incidents.role_definitions) == [local.incident_role_name] && strcontains(local.incident_role_name, "log-sym-uks-default-001")
    error_message = "Its role is made here, and named for the workspace, since a tenant holds one custom role of a name."
  }

  assert {
    condition     = tolist(module.logic_app_changes_incidents.scopes) == tolist([data.azurerm_log_analytics_workspace.sentinel.id])
    error_message = "The role is given at the workspace, not at a resource group or a subscription."
  }

  assert {
    condition     = toset(keys(module.analytics_rules.scheduled_alert_rules)) == toset(["Splunk alert not written", "Splunk incident change not made"])
    error_message = "A rule says when a change from Splunk was not made."
  }

  assert {
    condition     = strcontains(local.not_changed_query, "resource_workflowName_s =~ \"logic-sym-uks-default-incidents-004\"") && strcontains(local.not_changed_query, "Change = correlation_clientTrackingId_s")
    error_message = "That rule watches the second Logic App, and names the change by the key Splunk gave it."
  }

  assert {
    condition     = strcontains(local.not_changed_query, "ingestion_time() > ago(15m) and ingestion_time() <= now()")
    error_message = "A failed change is reported once: the query takes the logs that arrived in the fifteen minutes up to the end of the period, and no later."
  }
}

run "a_change_is_made_only_while_sentinel_says_what_splunk_saw" {
  command = plan

  assert {
    condition     = keys(jsondecode(local.changes_definition).triggers) == ["When_Splunk_changes_an_incident"]
    error_message = "`ldo-siem webhook show --for incidents` asks for the address of the trigger by this name."
  }

  # An incident's id goes into the address that is read and written. Azure takes no pattern in a trigger's
  # schema, so the id is held to a GUID's length there, and encoded where it is used.
  assert {
    condition     = jsondecode(local.changes_definition).triggers.When_Splunk_changes_an_incident.inputs.schema.properties.result.properties.incident == { type = "string", minLength = 36, maxLength = 36 } && jsondecode(local.changes_definition).triggers.When_Splunk_changes_an_incident.operationOptions == "EnableSchemaValidation"
    error_message = "The trigger refuses a change whose incident is not as long as a GUID, before a run starts."
  }

  assert {
    condition     = length(regexall("pattern", local.changes_definition)) == 0
    error_message = "Azure refuses a Logic App whose trigger's schema holds a pattern."
  }

  assert {
    condition = alltrue([
      for action in [jsondecode(local.changes_definition).actions.Read_the_incident, jsondecode(local.changes_definition).actions.If_Sentinel_does_not_say_it_already.actions.If_Sentinel_still_says_what_Splunk_saw.actions.Change_the_incident] :
      action.inputs.authentication == { type = "ManagedServiceIdentity", audience = "https://management.azure.com" } && action.inputs.uri == "@{parameters('incidents_uri')}/@{encodeUriComponent(triggerBody()?['result']?['incident'])}"
    ])
    error_message = "The Logic App reads and writes as its own identity, with no secret, and only one step below the one address."
  }

  assert {
    condition     = jsondecode(local.changes_definition).actions.If_Sentinel_does_not_say_it_already.actions.If_Sentinel_still_says_what_Splunk_saw.expression == { equals = ["@outputs('What_each_side_says')?['sentinel']", "@outputs('What_each_side_says')?['saw']"] }
    error_message = "Sentinel leads: its own change stands where it was made after Splunk last looked."
  }

  assert {
    condition     = jsondecode(local.changes_definition).actions.If_Sentinel_does_not_say_it_already.actions.If_Sentinel_still_says_what_Splunk_saw.else.actions.Leave_it_as_Sentinel_has_it.inputs.runStatus == "Cancelled"
    error_message = "A change that Sentinel's own overtook is not a failure, so the rule for failed runs passes over it."
  }

  assert {
    condition     = jsondecode(local.changes_definition).actions.If_Sentinel_does_not_say_it_already.actions.If_Sentinel_still_says_what_Splunk_saw.actions.Change_the_incident.inputs.body.etag == "@body('Read_the_incident')?['etag']"
    error_message = "The incident is written with the etag it was read with, so a change made in between is not written over."
  }

  assert {
    condition     = toset(keys(jsondecode(file("../../tests/samples/splunk-incident-change.json")).result)) == toset(keys(jsondecode(local.changes_definition).triggers.When_Splunk_changes_an_incident.inputs.schema.properties.result.properties))
    error_message = "The sample change has the properties Splunk's search sends, and the trigger knows each of them."
  }
}
