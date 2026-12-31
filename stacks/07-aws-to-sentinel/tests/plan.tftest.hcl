# Plans both routes with the Azure and AWS providers mocked: no sign-in to either cloud and nothing
# created. The archive provider is real, since it only zips a file on this machine.

mock_provider "azapi" {}
mock_provider "time" {}

mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = {
      subscription_id = "00000000-0000-0000-0000-000000000000"
      tenant_id       = "11111111-1111-1111-1111-111111111111"
      object_id       = "00000000-0000-0000-0000-000000000000"
    }
  }
}

# Known at plan, so that a test can follow a name to where it is used.
mock_provider "aws" {
  override_during = plan

  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }

  mock_data "aws_region" {
    defaults = { region = "eu-west-2" }
  }

  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }

  # A policy the modules write is not read back here: the tests look at what the stack hands them.
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }

  mock_data "aws_iam_outbound_web_identity_federation" {
    defaults = { issuer_identifier = "https://00000000-aaaa-bbbb-cccc-000000000000.tokens.sts.global.api.aws" }
  }

  # A provider the account has already is read by its ARN.
  mock_data "aws_iam_openid_connect_provider" {
    defaults = {
      arn            = "arn:aws:iam::111122223333:oidc-provider/sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d/"
      url            = "sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d/"
      client_id_list = ["api://1462b192-27f7-4cb9-8523-0f4ecb54b47e"]
    }
  }
}

variables {
  # Left false, the bucket module's check warns that a destroy empties the bucket, which a test counts
  # as a failure.
  aws_keep_log_files_on_destroy = true
}

override_data {
  target = data.azurerm_resource_group.platform
  values = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001" }
}

override_data {
  target = data.azurerm_log_analytics_workspace.sentinel
  values = {
    id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001/providers/Microsoft.OperationalInsights/workspaces/log-sym-uks-default-001"
    workspace_id = "22222222-2222-2222-2222-222222222222"
    location     = "uksouth"
  }
}

override_data {
  target = data.azurerm_monitor_data_collection_endpoint.platform
  values = {
    id                      = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-default-001/providers/Microsoft.Insights/dataCollectionEndpoints/dce-sym-uks-default-001"
    logs_ingestion_endpoint = "https://dce-sym-uks-default-001-abcd.uksouth-1.ingest.monitor.azure.com"
  }
}

run "both_routes_are_built_unless_one_is_chosen" {
  command = plan

  assert {
    condition     = output.method == "both" && length(module.trail) == 1 && length(module.connector) == 1 && length(module.function) == 1 && length(module.findings) == 1
    error_message = "Left alone, the stack builds the pull route and the push route."
  }

  assert {
    condition     = output.trail_name == "trail-sym-euw2-default-001" && output.queue_name == "sqs-sym-euw2-default-cloudtrail" && output.sentinel_role_name == "OIDC_sym-default-sentinel"
    error_message = "The pull route's trail, queue and role are named for the organisation, the Region and the environment, and the role's name starts with OIDC_ as Microsoft Sentinel asks."
  }

  assert {
    condition     = output.bucket_name == "s3-sym-euw2-default-cloudtrail-${substr(sha256("111122223333"), 0, 6)}"
    error_message = "The bucket's name ends in six characters worked out from the account, since every AWS account shares the names."
  }

  assert {
    condition     = output.function_name == "lambda-sym-euw2-default-push-to-sentinel" && output.failed_queue_name == "sqs-sym-euw2-default-push-failed" && local.event_rule_name == "rule-sym-euw2-default-guardduty"
    error_message = "The push route's function, queue and rule are named for the organisation, the Region and the environment."
  }

  assert {
    condition     = output.resource_group_name == "rg-sym-uks-default-007" && output.identity_name == "id-sym-uks-default-007" && output.findings_rule_name == "dcr-sym-uks-default-007"
    error_message = "What the push route builds in Azure carries this stack's number."
  }
}

# The other stack is found by the names it gives things. Its own tests hold it to these names.
run "the_workspace_and_the_endpoint_are_the_platforms" {
  command = plan

  assert {
    condition     = data.azurerm_log_analytics_workspace.sentinel.name == "log-sym-uks-default-001" && data.azurerm_log_analytics_workspace.sentinel.resource_group_name == "rg-sym-uks-default-001"
    error_message = "Both routes end in the workspace 01-platform made."
  }

  assert {
    condition     = data.azurerm_monitor_data_collection_endpoint.platform.name == "dce-sym-uks-default-001"
    error_message = "The function posts to the endpoint 01-platform made."
  }
}

run "sentinel_reads_one_queue_as_one_role_into_microsofts_table" {
  command = plan

  assert {
    condition     = toset(keys(module.connector[0].data_connectors)) == toset(["aws-cloudtrail"]) && module.connector[0].data_connectors["aws-cloudtrail"].kind == "aws_s3"
    error_message = "One connector reads the queue, and writes Microsoft's own table for CloudTrail."
  }

  assert {
    condition     = module.connector[0].workspace_id == data.azurerm_log_analytics_workspace.sentinel.id
    error_message = "The connector belongs to the workspace 01-platform made."
  }

  assert {
    condition     = time_sleep.aws_knows_the_role[0].create_duration == "60s"
    error_message = "Microsoft Sentinel tries the role when the connector is made, so the connector waits for AWS to know the role everywhere."
  }

  assert {
    condition     = local.trail_table == "AWSCloudTrail" && local.connector_name == "aws-cloudtrail"
    error_message = "CloudTrail's events go to the table Microsoft Sentinel's own content reads."
  }
}

run "only_this_workspace_can_be_handed_sentinels_role" {
  command = plan

  assert {
    condition     = local.sentinel_session == "MicrosoftSentinel_22222222-2222-2222-2222-222222222222"
    error_message = "The session Microsoft Sentinel signs in with is named after the workspace's id."
  }

  assert {
    condition     = module.microsoft_provider[0].trusts["Sentinel"].provider_arn == "arn:aws:iam::111122223333:oidc-provider/sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d/" && tolist(module.microsoft_provider[0].trusts["Sentinel"].audiences) == tolist(["api://1462b192-27f7-4cb9-8523-0f4ecb54b47e"])
    error_message = "The role is handed out only through Microsoft's provider, and only to Microsoft Sentinel's audience."
  }
}

run "sentinels_role_reads_the_queue_and_fetches_the_files_and_no_more" {
  command = plan

  assert {
    condition     = toset(keys(module.sentinel_role[0].inline_policy_documents)) == toset(["OIDC_sym-default-sentinel/read-the-queue", "OIDC_sym-default-sentinel/fetch-the-log-files"])
    error_message = "The role has two policies: one for the queue and one for the bucket's files."
  }

  assert {
    condition = alltrue([
      for statement in jsondecode(local.fetch_policy).Statement :
      statement.Action == "s3:GetObject" && statement.Resource == "arn:aws:s3:::${output.bucket_name}/*"
    ])
    error_message = "In the bucket the role can fetch an object and do nothing else."
  }

  assert {
    condition = alltrue([
      for statement in jsondecode(module.log_queue[0].receive_policy_json_by_queue["sqs-sym-euw2-default-cloudtrail"]).Statement :
      !contains(flatten([statement.Action]), "sqs:SendMessage") && !contains(flatten([statement.Action]), "sqs:*")
      && flatten([statement.Resource]) == ["arn:aws:sqs:eu-west-2:111122223333:sqs-sym-euw2-default-cloudtrail"]
    ])
    error_message = "On the queue the role can receive and delete messages of that one queue, and send none."
  }
}

run "the_function_signs_in_to_microsoft_with_a_token_and_no_secret" {
  command = plan

  assert {
    condition = alltrue([
      for credential in values(module.identity[0].federated_credentials) :
      credential.issuer == "https://00000000-aaaa-bbbb-cccc-000000000000.tokens.sts.global.api.aws"
      && credential.subject == "arn:aws:iam::111122223333:role/role-sym-default-push-to-sentinel"
      && credential.audience == tolist(["api://AzureADTokenExchange"])
    ]) && length(module.identity[0].federated_credentials) == 1
    error_message = "Microsoft Entra ID takes a token this AWS account signed, for the function's role alone, with Microsoft's own audience."
  }

  assert {
    condition = alltrue([
      for statement in jsondecode(local.token_policy).Statement :
      statement.Action == "sts:GetWebIdentityToken"
      && statement.Condition["ForAllValues:StringEquals"]["sts:IdentityTokenAudience"] == "api://AzureADTokenExchange"
      && statement.Condition.NumericLessThanEquals["sts:DurationSeconds"] == "300"
    ])
    error_message = "The function's role can ask for a token only for Microsoft's token exchange, and only a short one."
  }

  assert {
    condition     = toset(keys(module.function_role[0].inline_policy_documents)) == toset([for policy in ["write-its-log", "ask-for-a-token", "keep-what-failed"] : "role-sym-default-push-to-sentinel/${policy}"])
    error_message = "The function's role has three policies, and none of them reads anything in AWS."
  }
}

run "a_finding_is_shaped_into_microsofts_table_by_the_rule" {
  command = plan

  assert {
    condition     = local.finding_stream == "Custom-AWSGuardDutyFindings" && local.finding_table == "AWSGuardDuty"
    error_message = "The function sends to a stream of its own, and the rule writes the table Microsoft Sentinel's own connector writes."
  }

  assert {
    condition = toset(regexall("(?m)^    ([A-Za-z]+) = ", local.finding_transform_kql)[*][0]) == toset([
      "AccountId", "ActivityType", "Arn", "Description", "Id", "Partition", "Region", "ResourceDetails",
      "SchemaVersion", "ServiceDetails", "Severity", "TimeCreated", "TimeGenerated", "Title",
    ])
    error_message = "The query fills every column of AWSGuardDuty, and makes none of its own."
  }

  assert {
    condition     = jsondecode(local.finding_pattern) == { source = ["aws.guardduty"], "detail-type" = ["GuardDuty Finding"] }
    error_message = "The rule in AWS picks out GuardDuty's findings and nothing else."
  }
}

run "pull_alone_builds_nothing_of_the_push_route" {
  command = plan

  variables {
    aws_method = "pull"
  }

  assert {
    condition     = length(module.trail) == 1 && length(module.log_bucket) == 1 && length(module.log_queue) == 1 && length(module.sentinel_role) == 1 && length(module.connector) == 1
    error_message = "pull builds the trail, the bucket, the queue, the role and the connector."
  }

  assert {
    condition     = length(module.function) == 0 && length(module.function_role) == 0 && length(module.findings) == 0 && length(module.identity) == 0 && length(module.findings_rule) == 0 && length(module.rg) == 0 && length(module.failed_queue) == 0
    error_message = "pull builds no function, no rule and nothing in Azure but the connector."
  }

  assert {
    condition     = length(data.aws_iam_outbound_web_identity_federation.account) == 0
    error_message = "pull does not ask whether the account gives out web identity tokens, since nothing needs one."
  }

  assert {
    condition     = output.function_name == null && output.resource_group_name == null && output.bucket_name != null
    error_message = "The outputs name only what was built."
  }
}

run "push_alone_builds_nothing_of_the_pull_route" {
  command = plan

  variables {
    aws_method = "push"
  }

  assert {
    condition     = length(module.function) == 1 && length(module.function_role) == 1 && length(module.findings) == 1 && length(module.identity) == 1 && length(module.findings_rule) == 1 && length(module.failed_queue) == 1
    error_message = "push builds the rule, the function, its role and its queue in AWS, and the identity and the rule in Azure."
  }

  assert {
    condition     = length(module.trail) == 0 && length(module.log_bucket) == 0 && length(module.log_queue) == 0 && length(module.sentinel_role) == 0 && length(module.connector) == 0 && length(module.microsoft_provider) == 0 && length(time_sleep.aws_knows_the_role) == 0
    error_message = "push builds no trail, no bucket, no queue for Sentinel, no role for Sentinel and no connector."
  }

  assert {
    condition     = output.bucket_name == null && output.sentinel_role_name == null && output.function_name != null
    error_message = "The outputs name only what was built."
  }
}

run "an_account_that_gives_out_no_tokens_is_said_plainly" {
  command = plan

  override_data {
    target = data.aws_iam_outbound_web_identity_federation.account[0]
    values = { issuer_identifier = "" }
  }

  expect_failures = [data.aws_iam_outbound_web_identity_federation.account[0]]
}

run "an_account_that_trusts_microsoft_already_keeps_its_provider" {
  command = plan

  variables {
    aws_microsoft_provider_exists = true
  }

  assert {
    condition     = module.microsoft_provider[0].providers["Sentinel"].created == false
    error_message = "An account holds Microsoft's provider once, so one that is there is read and not made again."
  }

  assert {
    condition     = module.microsoft_provider[0].trusts["Sentinel"].provider_arn == "arn:aws:iam::111122223333:oidc-provider/sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d/"
    error_message = "Sentinel's role trusts the provider the account has."
  }
}

run "a_method_that_is_neither_is_refused" {
  command = plan

  variables {
    aws_method = "sync"
  }

  expect_failures = [var.aws_method]
}
