locals {
  env = terraform.workspace

  resource_group_name = "rg-${var.short}-${var.loc}-${local.env}-001"
  workspace_name      = "log-${var.short}-${var.loc}-${local.env}-001"
  dce_name            = "dce-${var.short}-${var.loc}-${local.env}-001"
  dcr_name            = "dcr-${var.short}-${var.loc}-${local.env}-001"

  # The table Splunk's alerts land in, one row per alert. This list is the only place a column is
  # named: `from` is the property as it arrives, `name` is the column it becomes. The table, the
  # stream and the KQL between them are all built from it.
  #
  # sid, search_name, app, owner, results_link and result are what Splunk's webhook sends, under
  # Splunk's own names. received and run_id are added by the Logic App that takes the call.
  alert_table  = "SplunkAlerts_CL"
  alert_stream = "Custom-${local.alert_table}"

  alert_columns = [
    { name = "TimeGenerated", type = "datetime", from = "received", description = "When the alert was received." },
    { name = "SearchName", type = "string", from = "search_name", description = "The Splunk saved search that raised the alert." },
    { name = "SearchId", type = "string", from = "sid", description = "Splunk's id for the run of that search." },
    { name = "App", type = "string", from = "app", description = "The Splunk app the search belongs to." },
    { name = "Owner", type = "string", from = "owner", description = "The Splunk user who owns the search." },
    { name = "ResultsLink", type = "string", from = "results_link", description = "A link to the results in Splunk." },
    { name = "Result", type = "dynamic", from = "result", description = "The result that raised the alert: every field Splunk returned for it." },
    { name = "RunId", type = "string", from = "run_id", description = "The Logic App run that carried the alert." },
  ]

  # The table Splunk's raw events land in, one row per event. The rule that fills it is in 04-to-sentinel,
  # with the folder on the Splunk server it reads.
  event_table = "SplunkEvents_CL"

  event_columns = [
    { name = "TimeGenerated", type = "datetime", description = "EventTime, or when the event arrived if that is over two days later." },
    { name = "EventTime", type = "datetime", description = "When the event happened, as Splunk read it." },
    { name = "SourceType", type = "string", description = "The Splunk sourcetype." },
    { name = "Source", type = "string", description = "The file, port or input the event came from." },
    { name = "HostName", type = "string", description = "The host the event came from." },
    { name = "SplunkIndex", type = "string", description = "The Splunk index, when the input names one." },
    { name = "Event", type = "string", description = "The event itself, as Splunk read it." },
    { name = "Computer", type = "string", description = "The server that sent the event here." },
  ]

  # Shaping happens here and not in Splunk or the Logic App: rename or work out a column in this
  # query and nobody else has to change anything.
  alert_transform_kql = "source | project ${join(", ", [for c in local.alert_columns : "${c.name} = ${c.from}"])}"
}
