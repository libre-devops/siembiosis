# Plans the alerts with every provider mocked: no Azure sign-in and nothing created.

mock_provider "azapi" {}
mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = {
      subscription_id = "00000000-0000-0000-0000-000000000000"
      tenant_id       = "00000000-0000-0000-0000-000000000000"
      object_id       = "00000000-0000-0000-0000-000000000000"
    }
  }
}
mock_provider "tls" {}

variables {
  # With no receiver the action group module's check warns, which a test counts as a failure.
  alert_email_addresses = ["soc@example.com"]
}

override_data {
  target = data.azurerm_resource_group.platform
  values = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001" }
}

override_data {
  target = data.azurerm_log_analytics_workspace.sentinel
  values = {
    id       = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001/providers/Microsoft.OperationalInsights/workspaces/log-sym-uks-default-001"
    location = "uksouth"
  }
}

override_data {
  target = data.azurerm_eventhub_namespace.to_splunk
  values = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-003/providers/Microsoft.EventHub/namespaces/evhns-sym-uks-default-bclj-003" }
}

run "six_alerts_watch_the_routes_and_one_the_workspace" {
  command = plan

  assert {
    condition = toset(keys(module.alerts.scheduled_query_alert_ids)) == toset([
      "sqr-sym-uks-default-unread-005",
      "sqr-sym-uks-default-empty-005",
      "sqr-sym-uks-default-events-005",
      "sqr-sym-uks-default-signin-005",
      "sqr-sym-uks-default-refused-005",
      "sqr-sym-uks-default-rows-005",
    ])
    error_message = "A rule for hubs nobody reads, for hubs nothing reaches, for a server gone quiet, for Splunk no longer signing in, for a sign-in refused and for a row refused."
  }

  assert {
    condition     = alltrue([for rule in values(local.alert_rules) : rule.enabled])
    error_message = "Every alert runs unless it is switched off."
  }

  assert {
    condition     = toset(keys(module.alerts.activity_log_alert_ids)) == toset(["ala-sym-uks-default-005"])
    error_message = "The rules read the workspace, so an alert that does not says when the workspace is down."
  }

  assert {
    condition     = toset(keys(module.action_group.ids)) == toset(["ag-sym-uks-default-005"])
    error_message = "One action group hears every alert."
  }

  assert {
    condition     = toset(keys(module.alerts.scheduled_query_alert_identities)) == toset(keys(local.alert_rules))
    error_message = "Each rule runs its query as an identity of its own."
  }
}

# The other stacks are found by the names they give things. Their own tests hold them to these names.
run "the_queries_look_for_what_the_other_stacks_made" {
  command = plan

  assert {
    condition     = data.azurerm_log_analytics_workspace.sentinel.name == "log-sym-uks-default-001" && data.azurerm_log_analytics_workspace.sentinel.resource_group_name == "rg-sym-uks-default-001"
    error_message = "The rules read the workspace 01-platform made."
  }

  assert {
    condition     = data.azurerm_eventhub_namespace.to_splunk[0].name == "evhns-sym-uks-default-bclj-003" && data.azurerm_eventhub_namespace.to_splunk[0].resource_group_name == "rg-sym-uks-default-003"
    error_message = "The hubs watched are in the namespace 03-to-splunk made, whose name holds four letters worked out from the subscription."
  }

  assert {
    condition     = strcontains(local.queries.hubs_unread, "let Hubs = \"evhns-sym-uks-default-bclj-003\";") && strcontains(local.queries.hubs_empty, "let Hubs = \"evhns-sym-uks-default-bclj-003\";")
    error_message = "Both queries about the hubs name that namespace."
  }

  assert {
    condition     = strcontains(local.queries.sign_in_stopped, "let App = \"sp-sym-uks-default-splunk\";") && strcontains(local.queries.sign_in_failed, "let App = \"sp-sym-uks-default-splunk\";")
    error_message = "The sign-ins watched are those of the app registration 03-to-splunk made."
  }

  assert {
    condition     = strcontains(local.queries.rows_refused, "let Rules = dynamic([\"dcr-sym-uks-default-001\",\"dcr-sym-uks-default-004\"]);")
    error_message = "The rules watched are the one for alerts, which 01-platform made, and the one for events, which 04-to-sentinel made."
  }
}

run "what_has_stopped_is_looked_for_over_two_days" {
  command = plan

  variables {
    hubs_quiet_hours    = 3
    events_quiet_hours  = 12
    sign_in_quiet_hours = 40
  }

  assert {
    condition     = strcontains(local.queries.hubs_unread, "let QuietFor = 3h;") && strcontains(local.queries.hubs_empty, "let QuietFor = 3h;") && strcontains(local.queries.events_stopped, "let QuietFor = 12h;") && strcontains(local.queries.sign_in_stopped, "let QuietFor = 40h;")
    error_message = "Each query takes its quiet spell from its variable."
  }

  assert {
    condition     = alltrue([for name in ["sqr-sym-uks-default-unread-005", "sqr-sym-uks-default-empty-005", "sqr-sym-uks-default-events-005", "sqr-sym-uks-default-signin-005"] : local.alert_rules[name].lookback == "P2D"])
    error_message = "A rule finds what stopped by reading back to when it last ran, so it reads as far as Azure lets it."
  }

  assert {
    condition     = local.alert_rules["sqr-sym-uks-default-events-005"].split_by == ["Computer"] && local.alert_rules["sqr-sym-uks-default-signin-005"].split_by == ["Resource"]
    error_message = "Each server and each thing signed in to has an alert of its own, so one is not hidden while another's is open."
  }
}

run "a_quiet_spell_as_long_as_the_rule_reads_is_refused" {
  command = plan

  variables {
    hubs_quiet_hours    = 48
    events_quiet_hours  = 48
    sign_in_quiet_hours = 48
  }

  expect_failures = [var.hubs_quiet_hours, var.events_quiet_hours, var.sign_in_quiet_hours]
}

# The metrics are the only thing this stack sets on another stack's resource.
run "the_hubs_metrics_go_to_the_workspace" {
  command = plan

  assert {
    condition     = module.hub_metrics.diagnostic_settings["hubs"].target_resource_id == "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-003/providers/Microsoft.EventHub/namespaces/evhns-sym-uks-default-bclj-003"
    error_message = "The namespace's metrics are sent to the workspace, where both alerts about the hubs read them."
  }

  assert {
    condition     = module.hub_metrics.diagnostic_setting_names["hubs"] == "diag-siembiosis-observability"
    error_message = "The setting has a name of its own, so it sits beside any other on the namespace."
  }
}

run "without_03_to_splunk_nothing_of_its_is_looked_for" {
  command = plan

  variables {
    alert_hubs_unread_enabled = false
    alert_hubs_empty_enabled  = false
  }

  assert {
    condition     = length(data.azurerm_eventhub_namespace.to_splunk) == 0 && length(module.hub_metrics.diagnostic_setting_names) == 0
    error_message = "With both alerts about the hubs off, the namespace is not looked for and nothing is set on it."
  }

  assert {
    condition     = length(module.alerts.scheduled_query_alert_ids) == 6 && !local.alert_rules["sqr-sym-uks-default-unread-005"].enabled && !local.alert_rules["sqr-sym-uks-default-empty-005"].enabled
    error_message = "The two rules stay, disabled."
  }
}

run "pull_alone_watches_nothing_that_goes_to_sentinel" {
  command = plan

  variables {
    direction = "pull"
  }

  assert {
    condition = toset([for name, rule in local.alert_rules : name if rule.enabled]) == toset([
      "sqr-sym-uks-default-unread-005",
      "sqr-sym-uks-default-empty-005",
      "sqr-sym-uks-default-signin-005",
      "sqr-sym-uks-default-refused-005",
    ])
    error_message = "With pull, the alerts about the hubs and about Splunk's sign-in run, and those about rows and events sent to Microsoft Sentinel do not."
  }

  assert {
    condition     = length(module.alerts.scheduled_query_alert_ids) == 6 && length(module.hub_metrics.diagnostic_setting_names) == 1
    error_message = "Every rule stays, so a change of direction makes and removes none, and the hubs' metrics are still sent."
  }
}

run "push_alone_watches_nothing_that_goes_to_splunk" {
  command = plan

  variables {
    direction = "push"
  }

  assert {
    condition = toset([for name, rule in local.alert_rules : name if rule.enabled]) == toset([
      "sqr-sym-uks-default-events-005",
      "sqr-sym-uks-default-rows-005",
    ])
    error_message = "With push, the alerts about rows and events sent to Microsoft Sentinel run, and those about the hubs and Splunk's sign-in do not."
  }

  assert {
    condition     = length(data.azurerm_eventhub_namespace.to_splunk) == 0 && length(module.hub_metrics.diagnostic_setting_names) == 0
    error_message = "With push there is no 03-to-splunk, so its namespace is not looked for and nothing is set on it."
  }

  assert {
    condition     = toset(keys(module.alerts.activity_log_alert_ids)) == toset(["ala-sym-uks-default-005"])
    error_message = "The workspace is watched in every direction."
  }
}

run "pull_alone_still_watches_the_certificate" {
  command = plan

  variables {
    direction          = "pull"
    splunk_certificate = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
  }

  override_data {
    target = data.tls_certificate.splunk
    values = { certificates = [{ not_after = "2027-06-23T10:11:12Z", sha1_fingerprint = "0123456789abcdef0123456789abcdef01234567" }] }
  }

  assert {
    condition     = local.alert_rules["sqr-sym-uks-default-cert-005"].enabled
    error_message = "Splunk signs in to pull, so its certificate is watched."
  }
}

run "push_alone_does_not_watch_the_certificate" {
  command = plan

  variables {
    direction          = "push"
    splunk_certificate = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
  }

  override_data {
    target = data.tls_certificate.splunk
    values = { certificates = [{ not_after = "2027-06-23T10:11:12Z", sha1_fingerprint = "0123456789abcdef0123456789abcdef01234567" }] }
  }

  assert {
    condition     = !local.alert_rules["sqr-sym-uks-default-cert-005"].enabled
    error_message = "Nothing signs in with the certificate when Splunk only pushes, so its rule stays and does not run."
  }
}

run "a_direction_that_is_not_one_of_the_three_is_refused" {
  command = plan

  variables {
    direction = "sync"
  }

  expect_failures = [var.direction]
}

run "one_alert_about_the_hubs_still_needs_their_metrics" {
  command = plan

  variables {
    alert_hubs_unread_enabled = false
  }

  assert {
    condition     = length(module.hub_metrics.diagnostic_setting_names) == 1
    error_message = "Either alert reads the metrics, so one of them alone still has them sent."
  }
}

run "the_certificate_is_not_watched_until_it_is_given" {
  command = plan

  assert {
    condition     = length(data.tls_certificate.splunk) == 0 && !contains(keys(local.alert_rules), "sqr-sym-uks-default-cert-005")
    error_message = "With no certificate there is no day to warn of, and no rule is made."
  }
}

run "the_certificate_is_watched_from_a_month_before_it_expires" {
  command = plan

  variables {
    splunk_certificate = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
  }

  # The mocked provider reads no certificate, so the day and the thumbprint are given.
  override_data {
    target = data.tls_certificate.splunk
    values = { certificates = [{ not_after = "2027-06-23T10:11:12Z", sha1_fingerprint = "0123456789abcdef0123456789abcdef01234567" }] }
  }

  assert {
    condition     = strcontains(local.queries.certificate_expiry, "let Certificates = datatable (Thumbprint: string, Expires: datetime) [\"0123456789ABCDEF0123456789ABCDEF01234567\", datetime(2027-06-23T10:11:12Z)];") && strcontains(local.queries.certificate_expiry, "let WarnBefore = 30d;")
    error_message = "The rule carries the certificate's thumbprint as Microsoft Entra ID shows it, the day it expires, and how long before that to start."
  }

  assert {
    condition     = local.alert_rules["sqr-sym-uks-default-cert-005"].frequency == "P1D" && local.alert_rules["sqr-sym-uks-default-cert-005"].resolves == false && local.alert_rules["sqr-sym-uks-default-cert-005"].split_by == ["Thumbprint"]
    error_message = "It runs once a day and does not resolve, so the email comes daily, and names the certificate, until that one is retired."
  }

  assert {
    condition     = length(module.alerts.scheduled_query_alert_ids) == 7
    error_message = "The certificate's rule joins the other six."
  }
}

run "both_certificates_are_watched_while_splunk_changes_over" {
  command = plan

  variables {
    splunk_certificate        = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    splunk_second_certificate = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n"
  }

  override_data {
    target = data.tls_certificate.splunk
    values = { certificates = [{ not_after = "2027-06-23T10:11:12Z", sha1_fingerprint = "0123456789abcdef0123456789abcdef01234567" }] }
  }

  assert {
    condition     = toset(keys(data.tls_certificate.splunk)) == toset(["splunk", "second"]) && length(local.certificates) == 2
    error_message = "The old certificate still stops Splunk the day it expires, so it is watched until it is retired."
  }

  assert {
    condition     = length(module.alerts.scheduled_query_alert_ids) == 7
    error_message = "Two certificates are one rule, which names whichever is close to its last day."
  }
}

run "the_second_certificate_alone_is_watched" {
  command = plan

  variables {
    splunk_second_certificate = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n"
  }

  override_data {
    target = data.tls_certificate.splunk
    values = { certificates = [{ not_after = "2027-06-23T10:11:12Z", sha1_fingerprint = "0123456789abcdef0123456789abcdef01234567" }] }
  }

  assert {
    condition     = toset(keys(data.tls_certificate.splunk)) == toset(["second"]) && contains(keys(local.alert_rules), "sqr-sym-uks-default-cert-005")
    error_message = "After the older certificate is retired, the one left is watched whichever place it has."
  }
}

run "a_private_key_is_refused" {
  command = plan

  variables {
    splunk_certificate = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"
  }

  expect_failures = [var.splunk_certificate]
}

run "an_alert_that_is_switched_off_is_kept_and_does_not_run" {
  command = plan

  variables {
    alert_events_stopped_enabled = false
    alert_workspace_down_enabled = false
  }

  assert {
    condition     = local.alert_rules["sqr-sym-uks-default-events-005"].enabled == false && length(module.alerts.scheduled_query_alert_ids) == 6
    error_message = "The rule stays, disabled, so switching it back on changes nothing else."
  }
}

run "an_address_listed_twice_is_refused" {
  command = plan

  variables {
    alert_email_addresses = ["soc@example.com", "SOC@example.com"]
  }

  expect_failures = [var.alert_email_addresses]
}

run "a_workspace_in_another_region_is_refused" {
  command = plan

  variables {
    location = "ukwest"
  }

  expect_failures = [data.azurerm_log_analytics_workspace.sentinel]
}
