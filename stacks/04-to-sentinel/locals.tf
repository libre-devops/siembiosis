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

  # The names 02-splunk gives its resource group and the address its server calls from.
  test_server_rg_name = "rg-${var.short}-${var.loc}-${local.env}-002"
  test_server_ip_name = "pip-${var.short}-${var.loc}-${local.env}-002"

  # The name 03-to-splunk gives the app registration Splunk signs in as.
  splunk_app_name = "sp-${var.short}-${var.loc}-${local.env}-splunk"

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

  # The Logic App that changes an incident as Splunk asks, which is built with sync_back alone. It reads
  # and writes one address: the incidents of the one workspace.
  changes_logic_app_name = "logic-${var.short}-${var.loc}-${local.env}-incidents-004"
  changes_definition     = file("${path.module}/workflows/splunk-incident-change.json")
  incidents_uri          = "https://management.azure.com${data.azurerm_log_analytics_workspace.sentinel.id}/providers/Microsoft.SecurityInsights/incidents"

  # Its role. A tenant holds one custom role of a name, so the name holds the workspace's, and four
  # letters worked out from the subscription as 03-to-splunk works them out.
  unique             = join("", [for i in range(4) : substr("abcdefghijklmnop", parseint(substr(sha256(data.azurerm_client_config.current.subscription_id), i, 1), 16), 1)])
  incident_role_name = "SIEMbiosis: change incidents in ${local.workspace_name} (${local.unique})"

  # Every alert's name starts with this. By the name, and by its address in Defender, the query knows an
  # incident that Splunk read back, and passes over it.
  alert_name_prefix = "Splunk: "
  alert_query       = templatefile("${path.module}/queries/splunk-alert.kql.tftpl", { alert_name_prefix = local.alert_name_prefix })
  not_written_query = templatefile("${path.module}/queries/logic-app-run-failed.kql.tftpl", { logic_app_name = local.logic_app_name, tracked = "SearchId" })
  not_changed_query = templatefile("${path.module}/queries/logic-app-run-failed.kql.tftpl", { logic_app_name = local.changes_logic_app_name, tracked = "Change" })

  # Splunk's raw events. The columns of the table are 01-platform's.
  events_rule_name    = "dcr-${var.short}-${var.loc}-${local.env}-004"
  event_table         = "SplunkEvents_CL"
  event_stream        = "Custom-SplunkEvents"
  event_transform_kql = trimspace(file("${path.module}/queries/splunk-event.kql"))

  # A line as Splunk writes it, and what the agent adds to it. The time is in seconds since 1970.
  event_properties = {
    TimeGenerated = "datetime"
    Computer      = "string"
    FilePath      = "string"
    time          = "real"
    host          = "string"
    source        = "string"
    sourcetype    = "string"
    index         = "string"
    event         = "string"
  }

  # Splunk's folders are year=2026/month=12/day=25. The agent takes a wildcard in the file's name and in
  # the folder above it, and nowhere else, so every month is listed. Azure takes 20 patterns in a source
  # and ten sources in a rule, so each year is a source of its own, and ten years is as far as it goes.
  separator = strcontains(var.splunk_events_folder, "\\") ? "\\" : "/"
  event_files = {
    for year in range(2026, 2036) : tostring(year) => [
      for month in range(1, 13) :
      join(local.separator, [var.splunk_events_folder, "year=${year}", format("month=%02d", month), "*", "*.ndjson"])
    ]
  }

  # Azure takes ranges, so a single address becomes a range of one. The address of the server 02-splunk
  # built joins the ones you list.
  callers = concat(
    [for a in var.splunk_ip_addresses : strcontains(a, "/") ? a : "${a}/32"],
    [for ip in data.azurerm_public_ip.test_server : "${ip.ip_address}/32"],
  )

  # Who Vector signs in as: the app registration you name, or the one 03-to-splunk made.
  vector_identity = var.vector_identity == null ? null : {
    client_id   = coalesce(var.vector_identity.client_id, one(data.azuread_service_principal.splunk[*].client_id))
    object_id   = coalesce(var.vector_identity.object_id, one(data.azuread_service_principal.splunk[*].object_id))
    certificate = var.vector_identity.certificate
  }
}
