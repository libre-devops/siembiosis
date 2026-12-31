locals {
  env = terraform.workspace

  # Which of the two routes are built.
  pull = contains(["both", "pull"], var.aws_method)
  push = contains(["both", "push"], var.aws_method)

  # What is built in Azure, for the push route: the identity the function signs in as, and the rule
  # that shapes what it sends.
  resource_group_name = "rg-${var.short}-${var.loc}-${local.env}-007"
  identity_name       = "id-${var.short}-${var.loc}-${local.env}-007"
  findings_rule_name  = "dcr-${var.short}-${var.loc}-${local.env}-007"

  # The names 01-platform gives what this stack builds on.
  platform_rg_name = "rg-${var.short}-${var.loc}-${local.env}-001"
  workspace_name   = "log-${var.short}-${var.loc}-${local.env}-001"
  dce_name         = "dce-${var.short}-${var.loc}-${local.env}-001"

  # What is built in AWS. A bucket's name is shared by every AWS account, so it ends in six characters
  # worked out from this account's id.
  aws_stem   = "${var.short}-${var.aws_loc}-${local.env}"
  aws_suffix = substr(sha256(data.aws_caller_identity.current.account_id), 0, 6)
  partition  = data.aws_partition.current.partition

  # The pull route: a trail writes log files to a bucket, the bucket tells a queue of each, and
  # Microsoft Sentinel reads the queue and fetches the file.
  trail_name     = "trail-${local.aws_stem}-001"
  bucket_name    = "s3-${local.aws_stem}-cloudtrail-${local.aws_suffix}"
  bucket_arn     = "arn:${local.partition}:s3:::${local.bucket_name}"
  queue_name     = "sqs-${local.aws_stem}-cloudtrail"
  connector_name = "aws-cloudtrail"
  trail_table    = "AWSCloudTrail"

  # Microsoft Sentinel uses a role only when its name starts with OIDC_, and signs in with a session
  # named after the workspace, which is what keeps another tenant's Sentinel out.
  sentinel_role_name = "OIDC_${var.short}-${local.env}-sentinel"
  sentinel_session   = "MicrosoftSentinel_${data.azurerm_log_analytics_workspace.sentinel.workspace_id}"

  # In the bucket Sentinel's role can fetch an object, and do nothing else.
  fetch_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "FetchTheLogFiles"
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "${local.bucket_arn}/*"
    }]
  })

  # The push route: a rule hands each of GuardDuty's findings to a function, which posts it to the
  # Logs Ingestion API. What it could not deliver is kept in a queue.
  event_rule_name    = "rule-${local.aws_stem}-guardduty"
  function_name      = "lambda-${local.aws_stem}-push-to-sentinel"
  function_role_name = "role-${var.short}-${local.env}-push-to-sentinel"
  function_role_arn  = "arn:${local.partition}:iam::${data.aws_caller_identity.current.account_id}:role/${local.function_role_name}"
  log_group_name     = "/${var.short}/${local.env}/lambda/push-to-sentinel"
  failed_queue_name  = "sqs-${local.aws_stem}-push-failed"

  # The function shows Microsoft Entra ID a token AWS signs for it, in place of a secret. This is the
  # audience Microsoft asks such a token to carry.
  token_audience = "api://AzureADTokenExchange"

  # The function's role can ask AWS for a token only with that audience, and only a short one. The
  # function asks for 60 seconds, which is as short as AWS gives.
  token_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "AskForATokenForMicrosoft"
      Effect   = "Allow"
      Action   = "sts:GetWebIdentityToken"
      Resource = "*"
      Condition = {
        "ForAllValues:StringEquals" = { "sts:IdentityTokenAudience" = local.token_audience }
        NumericLessThanEquals       = { "sts:DurationSeconds" = "300" }
      }
    }]
  })

  # An event as EventBridge hands it over: the finding is in detail, and nothing else is read. The rule
  # in Azure shapes it into the table Microsoft Sentinel's own connector writes, so the same analytics
  # rules, hunting queries and workbooks read a finding whichever way it came.
  finding_stream        = "Custom-AWSGuardDutyFindings"
  finding_table         = "AWSGuardDuty"
  finding_transform_kql = trimspace(file("${path.module}/queries/guardduty-finding.kql"))
  finding_pattern       = jsonencode({ source = ["aws.guardduty"], "detail-type" = ["GuardDuty Finding"] })
}
