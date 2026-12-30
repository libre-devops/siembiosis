locals {
  env = terraform.workspace

  resource_group_name = "rg-${var.short}-${var.loc}-${local.env}-005"
  action_group_name   = "ag-${var.short}-${var.loc}-${local.env}-005"

  # The names the other stacks give what this one watches.
  platform_rg_name  = "rg-${var.short}-${var.loc}-${local.env}-001"
  workspace_name    = "log-${var.short}-${var.loc}-${local.env}-001"
  alerts_rule_name  = "dcr-${var.short}-${var.loc}-${local.env}-001"
  to_splunk_rg_name = "rg-${var.short}-${var.loc}-${local.env}-003"
  splunk_app_name   = "sp-${var.short}-${var.loc}-${local.env}-splunk"
  events_rule_name  = "dcr-${var.short}-${var.loc}-${local.env}-004"

  # 03-to-splunk puts four letters in its namespace's name, worked out from the subscription. They are
  # worked out the same way here, and each stack's tests hold it to the same name.
  unique         = join("", [for i in range(4) : substr("abcdefghijklmnop", parseint(substr(sha256(data.azurerm_client_config.current.subscription_id), i, 1), 16), 1)])
  namespace_name = "evhns-${var.short}-${var.loc}-${local.env}-${local.unique}-003"

  # Splunk pulls from Microsoft and pushes to Microsoft Sentinel. An alert runs only where its direction
  # is taken.
  pulls  = var.direction != "push"
  pushes = var.direction != "pull"

  # Both alerts about the hubs read the namespace's metrics, so either one has them sent to the workspace.
  hubs_watched = local.pulls && (var.alert_hubs_unread_enabled || var.alert_hubs_empty_enabled)

  # One scheduled query rule for each alert. The resource's name follows the naming convention, with a
  # word for what it watches. Its display name says what happened, since that is what the email shows.
  sqr_hubs_unread_name        = "sqr-${var.short}-${var.loc}-${local.env}-unread-005"
  sqr_hubs_empty_name         = "sqr-${var.short}-${var.loc}-${local.env}-empty-005"
  sqr_events_stopped_name     = "sqr-${var.short}-${var.loc}-${local.env}-events-005"
  sqr_sign_in_stopped_name    = "sqr-${var.short}-${var.loc}-${local.env}-signin-005"
  sqr_sign_in_failed_name     = "sqr-${var.short}-${var.loc}-${local.env}-refused-005"
  sqr_rows_refused_name       = "sqr-${var.short}-${var.loc}-${local.env}-rows-005"
  sqr_certificate_expiry_name = "sqr-${var.short}-${var.loc}-${local.env}-cert-005"

  # An activity log alert has no display name, so its hidden-title tag says what it watches.
  ala_workspace_down_name = "ala-${var.short}-${var.loc}-${local.env}-005"

  # The certificates 03-to-splunk holds for Splunk, by the place each has there.
  splunk_certificates = merge(
    var.splunk_certificate == null ? {} : { splunk = var.splunk_certificate },
    var.splunk_second_certificate == null ? {} : { second = var.splunk_second_certificate },
  )

  # Each one's thumbprint, which is how Microsoft Entra ID and Splunk both name it, and the day it
  # expires, read out of the certificate.
  certificates = [
    for place in sort(keys(data.tls_certificate.splunk)) : {
      thumbprint = upper(data.tls_certificate.splunk[place].certificates[0].sha1_fingerprint)
      expires    = data.tls_certificate.splunk[place].certificates[0].not_after
    }
  ]

  # Each query runs as it stands in Log Analytics, with the defaults its own `let` lines give. Here
  # those lines are set from the variables and from the names above.
  queries = {
    hubs_unread = replace(replace(
      file("${path.module}/queries/hubs-unread.kql"),
      "/let Hubs = [^;]*;/", "let Hubs = \"${local.namespace_name}\";"),
    "/let QuietFor = [^;]*;/", "let QuietFor = ${var.hubs_quiet_hours}h;")

    hubs_empty = replace(replace(
      file("${path.module}/queries/hubs-empty.kql"),
      "/let Hubs = [^;]*;/", "let Hubs = \"${local.namespace_name}\";"),
    "/let QuietFor = [^;]*;/", "let QuietFor = ${var.hubs_quiet_hours}h;")

    events_stopped = replace(
      file("${path.module}/queries/events-stopped.kql"),
    "/let QuietFor = [^;]*;/", "let QuietFor = ${var.events_quiet_hours}h;")

    sign_in_stopped = replace(replace(
      file("${path.module}/queries/sign-in-stopped.kql"),
      "/let App = [^;]*;/", "let App = \"${local.splunk_app_name}\";"),
    "/let QuietFor = [^;]*;/", "let QuietFor = ${var.sign_in_quiet_hours}h;")

    sign_in_failed = replace(
      file("${path.module}/queries/sign-in-failed.kql"),
    "/let App = [^;]*;/", "let App = \"${local.splunk_app_name}\";")

    rows_refused = replace(
      file("${path.module}/queries/rows-refused.kql"),
    "/let Rules = [^;]*;/", "let Rules = dynamic(${jsonencode([local.alerts_rule_name, local.events_rule_name])});")

    certificate_expiry = length(local.certificates) == 0 ? null : replace(replace(
      file("${path.module}/queries/certificate-expiry.kql"),
      "/let Certificates = [^;]*;/", "let Certificates = datatable (Thumbprint: string, Expires: datetime) [${join(", ", [for c in local.certificates : "\"${c.thumbprint}\", datetime(${c.expires})"])}];"),
    "/let WarnBefore = [^;]*;/", "let WarnBefore = ${var.certificate_expiry_warning_days}d;")
  }

  # How much each run reads when it looks for something that happened: longer than any frequency the
  # stack offers, so a log that reaches the workspace late is still read.
  window = "PT1H"

  # How much each run reads when it looks for something that has stopped: two days, the longest a
  # scheduled query rule reads. What sent nothing in all that time is taken as never having started.
  lookback = "P2D"

  # split_by names the columns Azure Monitor splits a rule's rows by. It keeps an alert of its own for
  # each value, which fires and resolves by itself, so one server's silence is not hidden while
  # another's alert is open.
  #
  # resolves says whether the alert closes once its query returns nothing. The certificate's does not:
  # it fires each day it runs, so the email comes daily until that certificate is retired.
  all_alert_rules = {
    (local.sqr_hubs_unread_name) = {
      display_name = "Splunk has stopped reading the event hubs"
      description  = "Events have reached the namespace ${local.namespace_name} and nothing has read any for ${var.hubs_quiet_hours} hours. Splunk is down, its add-on's input is off, or it can no longer sign in. A hub keeps what has not been read for as long as event_hub_retention_days in 03-to-splunk says, and then it is lost."
      severity     = 1
      enabled      = local.pulls && var.alert_hubs_unread_enabled
      query        = local.queries.hubs_unread
      frequency    = var.alert_evaluation_frequency
      window       = local.window
      lookback     = local.lookback
      resolves     = true
      split_by     = []
    }

    (local.sqr_hubs_empty_name) = {
      display_name = "Nothing is reaching the event hubs"
      description  = "Events reached the namespace ${local.namespace_name} within the last two days, and none has for ${var.hubs_quiet_hours} hours. Defender's stream is a setting of the tenant, which somebody may have removed, and a data export rule can be switched off. Splunk has nothing new to read meanwhile."
      severity     = 2
      enabled      = local.pulls && var.alert_hubs_empty_enabled
      query        = local.queries.hubs_empty
      frequency    = var.alert_evaluation_frequency
      window       = local.window
      lookback     = local.lookback
      resolves     = true
      split_by     = []
    }

    (local.sqr_events_stopped_name) = {
      display_name = "A Splunk server has stopped sending events"
      description  = "A server that sent Splunk's events to SplunkEvents_CL within the last two days has sent none for ${var.events_quiet_hours} hours. The sender on it has stopped, cannot sign in or cannot reach Azure, or Splunk no longer writes to its events folder. The files wait on the server, so nothing is lost until they are cleared out, which is after three days on the server 02-splunk builds."
      severity     = 1
      enabled      = local.pushes && var.alert_events_stopped_enabled
      query        = local.queries.events_stopped
      frequency    = var.alert_evaluation_frequency
      window       = local.window
      lookback     = local.lookback
      resolves     = true
      split_by     = ["Computer"]
    }

    (local.sqr_sign_in_stopped_name) = {
      display_name = "Splunk has stopped signing in to Microsoft"
      description  = "The app registration ${local.splunk_app_name} signed in within the last two days and has not for ${var.sign_in_quiet_hours} hours. Each thing it signs in to has an alert of its own: Microsoft Graph carries incidents, Azure Event Hubs carries Defender's events and Sentinel's tables, and Azure Monitor carries what Vector sends. A hub keeps what Splunk has not read for as long as event_hub_retention_days in 03-to-splunk says, and then it is lost."
      severity     = 1
      enabled      = local.pulls && var.alert_sign_in_stopped_enabled
      query        = local.queries.sign_in_stopped
      frequency    = var.alert_evaluation_frequency
      window       = local.window
      lookback     = local.lookback
      resolves     = true
      split_by     = ["Resource"]
    }

    (local.sqr_sign_in_failed_name) = {
      display_name = "Splunk could not sign in to Microsoft"
      description  = "Microsoft Entra ID refused a sign-in by the app registration ${local.splunk_app_name}. The usual cause is a certificate that has expired or that 03-to-splunk no longer holds. The sign-in-failed query gives the error code and what it said."
      severity     = 1
      enabled      = local.pulls && var.alert_sign_in_failed_enabled
      query        = local.queries.sign_in_failed
      frequency    = var.alert_evaluation_frequency
      window       = local.window
      lookback     = null
      resolves     = true
      split_by     = ["Resource"]
    }

    (local.sqr_rows_refused_name) = {
      display_name = "Azure refused what Splunk sent"
      description  = "A data collection rule could not write an alert or an event from Splunk, and logged why. The row is dropped. The rows-refused query gives the rule, the stream and the message."
      severity     = 2
      enabled      = local.pushes && var.alert_rows_refused_enabled
      query        = local.queries.rows_refused
      frequency    = var.alert_evaluation_frequency
      window       = local.window
      lookback     = null
      resolves     = true
      split_by     = ["Rule"]
    }

    (local.sqr_certificate_expiry_name) = {
      display_name = "Splunk's certificate is about to expire"
      description  = "A certificate Splunk may sign in to Microsoft with has ${var.certificate_expiry_warning_days} days or fewer left, or has expired. If Splunk still uses it when it lapses, incidents, Defender's events and Sentinel's tables stop reaching Splunk, and Vector stops sending. Whoever runs Splunk makes a new one, ldo-siem certificate rotate adds it, and ldo-siem certificate retire drops this one once Splunk has changed over."
      severity     = 2
      enabled      = local.pulls && var.alert_certificate_expiry_enabled
      query        = local.queries.certificate_expiry
      frequency    = "P1D"
      window       = "P1D"
      lookback     = null
      resolves     = false
      split_by     = ["Thumbprint"]
    }
  }

  # The certificate's rule has no query without a certificate, and is then left out.
  alert_rules = { for name, rule in local.all_alert_rules : name => rule if rule.query != null }
}
