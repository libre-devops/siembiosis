locals {
  env = terraform.workspace

  resource_group_name = "rg-${var.short}-${var.loc}-${local.env}-004"
  logic_app_name      = "logic-${var.short}-${var.loc}-${local.env}-004"

  # The names 01-platform gives what this stack builds on.
  platform_rg_name = "rg-${var.short}-${var.loc}-${local.env}-001"
  workspace_name   = "log-${var.short}-${var.loc}-${local.env}-001"
  dce_name         = "dce-${var.short}-${var.loc}-${local.env}-001"
  dcr_name         = "dcr-${var.short}-${var.loc}-${local.env}-001"
  alert_stream     = "Custom-SplunkAlerts_CL"

  # The Logic App exactly as the portal's code view shows it. What it sends is read back out of it, so
  # that upstream.tf can hold it against the rule.
  definition      = file("${path.module}/workflows/splunk-alert.json")
  sent_properties = toset(keys(jsondecode(local.definition).actions.Write_the_alert.inputs.body[0]))

  logs_ingestion_uri = format(
    "%s/dataCollectionRules/%s/streams/%s?api-version=2023-01-01",
    data.azurerm_monitor_data_collection_endpoint.alerts.logs_ingestion_endpoint,
    data.azurerm_monitor_data_collection_rule.alerts.immutable_id,
    local.alert_stream,
  )

  # Every alert's name starts with this, and the query passes over a result that quotes it: that is what
  # stops an incident Splunk reads back from raising the next one.
  alert_name_prefix = "Splunk: "
  alert_query       = templatefile("${path.module}/queries/splunk-alert.kql.tftpl", { alert_name_prefix = local.alert_name_prefix })
  not_written_query = templatefile("${path.module}/queries/splunk-alert-not-written.kql.tftpl", { logic_app_name = local.logic_app_name })

  # Azure takes ranges, so a single address becomes a range of one.
  callers = [for a in var.splunk_ip_addresses : strcontains(a, "/") ? a : "${a}/32"]
}
