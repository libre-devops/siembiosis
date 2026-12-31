# AWS as a source for Microsoft Sentinel, by both methods. Pull: a trail writes CloudTrail's log files to
# a bucket, and Sentinel's own connector fetches them. Push: a function in AWS sends each of GuardDuty's
# findings to the Logs Ingestion API as it is raised. Neither keeps a secret in the other cloud.
module "tags" {
  source  = "libre-devops/tags/azurerm"
  version = "~> 4.0"

  cost_centre     = var.cost_centre
  owner           = var.owner
  deployed_branch = var.deployed_branch
  deployed_repo   = var.deployed_repo
  additional_tags = { Application = "siembiosis" }

  # LastUpdated changes on every plan; left on, every apply would update every resource's tags.
  include_timestamp_tags = false
}

module "aws_tags" {
  source  = "libre-devops/tags/aws"
  version = "~> 6.0"

  cost_centre     = var.cost_centre
  owner           = var.owner
  deployed_branch = var.deployed_branch
  deployed_repo   = var.deployed_repo
  additional_tags = { Application = "siembiosis" }

  include_timestamp_tags = false
}

# ---------------------------------------------------------------------------------------------------
# Pull: Microsoft Sentinel fetches CloudTrail's log files.
# ---------------------------------------------------------------------------------------------------

# Microsoft's identity provider, which an account holds once. Sentinel signs in to AWS through it.
module "microsoft_provider" {
  count = local.pull ? 1 : 0

  source  = "libre-devops/iam-oidc-provider/aws"
  version = "~> 6.0"

  tags = module.aws_tags.tags

  oidc_providers = {
    Sentinel = {
      preset = "microsoft-sentinel"
      create = !var.aws_microsoft_provider_exists
    }
  }
}

# The queue Sentinel reads: a message for each new log file. A message Sentinel has taken five times
# and not finished with goes to the dead-letter queue the module makes beside it.
module "log_queue" {
  count = local.pull ? 1 : 0

  source  = "libre-devops/sqs-queue/aws"
  version = "~> 6.1"

  region = var.aws_region
  tags   = module.aws_tags.tags

  queues = {
    (local.queue_name) = {
      # The longest AWS keeps a message, so a connector that has stopped for a week loses nothing.
      message_retention_seconds = 1209600

      senders = {
        # The bucket's ARN written from its name, because the bucket needs the queue first.
        LogBucket = {
          services    = ["s3.amazonaws.com"]
          source_arns = [local.bucket_arn]
        }
      }
    }
  }
}

# The bucket the trail writes to. It lets the trail write, and tells the queue of each log file. It is
# only where a file waits for Sentinel, so a file is deleted after aws_log_file_days, and a destroy
# empties the bucket unless aws_keep_log_files_on_destroy says to keep them. The module warns of that
# at every plan, which is its way of making sure it was meant.
module "log_bucket" {
  count = local.pull ? 1 : 0

  source  = "libre-devops/s3-bucket/aws"
  version = "~> 6.1"

  region = var.aws_region
  tags   = module.aws_tags.tags

  buckets = {
    (local.bucket_name) = {
      force_destroy = !var.aws_keep_log_files_on_destroy

      policy_statements = module.trail[0].bucket_policy_statements[local.trail_name]

      lifecycle_rules = [
        {
          id                            = "delete-what-sentinel-has-read"
          expiration                    = { days = var.aws_log_file_days }
          noncurrent_version_expiration = { noncurrent_days = 1 }
        }
      ]

      # One kind of log to a queue, as Sentinel asks. The prefix and the suffix leave the digest files out.
      notifications = {
        queues = {
          new-log-files = {
            queue_arn     = module.log_queue[0].arns[local.queue_name]
            filter_prefix = module.trail[0].s3_log_prefixes[local.trail_name]
            filter_suffix = ".json.gz"
          }
        }
      }
    }
  }
}

# The trail: management events of every Region, which is what AWS records for an account at no charge
# the first time. Where the account has a trail already, this one is a second copy, which AWS bills.
module "trail" {
  count = local.pull ? 1 : 0

  source  = "libre-devops/cloudtrail/aws"
  version = "~> 6.0"

  region = var.aws_region
  tags   = module.aws_tags.tags

  trails = {
    (local.trail_name) = {
      # The bucket's name and not an output of its module: the bucket needs this module first.
      s3_bucket_name = local.bucket_name
    }
  }

  # CloudTrail refuses a bucket whose policy does not let it write yet.
  wait_for = module.log_bucket[0].policies
}

# The role Sentinel works as. It can read the one queue and fetch the bucket's files, and nothing else.
# Only Microsoft's provider can hand it out, to a session named after this workspace.
module "sentinel_role" {
  count = local.pull ? 1 : 0

  source  = "libre-devops/iam-role/aws"
  version = "~> 6.1"

  tags = module.aws_tags.tags

  roles = {
    (local.sentinel_role_name) = {
      description = "Microsoft Sentinel reads CloudTrail's log files as this role."

      trust = {
        oidc = { Sentinel = module.microsoft_provider[0].trusts["Sentinel"] }
        conditions = [{
          test     = "StringEquals"
          variable = "sts:RoleSessionName"
          values   = [local.sentinel_session]
        }]
      }

      inline_policies = {
        read-the-queue      = { json = module.log_queue[0].receive_policy_json_by_queue[local.queue_name] }
        fetch-the-log-files = { json = local.fetch_policy }
      }
    }
  }
}

# Microsoft Sentinel tries the role when the connector is made, and AWS takes a while to know a new
# role and its policies everywhere. The wait starts when the role, the queue and the bucket are done.
resource "time_sleep" "aws_knows_the_role" {
  count = local.pull ? 1 : 0

  create_duration = "60s"

  triggers = {
    role_arn  = module.sentinel_role[0].arns[local.sentinel_role_name]
    queue_url = module.log_queue[0].urls[local.queue_name]
  }

  depends_on = [module.sentinel_role, module.log_bucket, module.trail]
}

# Sentinel's own connector for AWS, told which role to work as, which queue to read and which table to
# write. The table is Microsoft's, so Sentinel's content for AWS reads it as it is.
module "connector" {
  count = local.pull ? 1 : 0

  source  = "libre-devops/sentinel-data-connector/azurerm"
  version = "~> 5.0"

  workspace_id = data.azurerm_log_analytics_workspace.sentinel.id

  data_connectors = {
    (local.connector_name) = {
      kind              = "aws_s3"
      aws_role_arn      = time_sleep.aws_knows_the_role[0].triggers["role_arn"]
      destination_table = local.trail_table
      sqs_urls          = [time_sleep.aws_knows_the_role[0].triggers["queue_url"]]
    }
  }
}

# ---------------------------------------------------------------------------------------------------
# Push: a function in AWS sends GuardDuty's findings.
# ---------------------------------------------------------------------------------------------------

module "rg" {
  count = local.push ? 1 : 0

  source  = "libre-devops/rg/azurerm"
  version = "~> 5.0"

  resource_groups = [{ name = local.resource_group_name, location = var.location, tags = merge(module.tags.tags, { "hidden-title" = "siembiosis AWS to Sentinel" }) }]
}

# Who the function is in Azure. It has no secret: Microsoft Entra ID takes a token that this AWS account
# signed for the function's role, and for no other role.
module "identity" {
  count = local.push ? 1 : 0

  source  = "libre-devops/user-assigned-managed-identity/azurerm"
  version = "~> 5.2"

  resource_group_id = module.rg[0].ids[local.resource_group_name]
  location          = var.location
  tags              = module.tags.tags

  user_assigned_identities = {
    (local.identity_name) = {
      federated_credentials = {
        aws-function = {
          issuer = data.aws_iam_outbound_web_identity_federation.account[0].issuer_identifier
          # The role's ARN written from its name, so that the plan knows it before the role is there.
          subject  = local.function_role_arn
          audience = [local.token_audience]
        }
      }
    }
  }
}

# The rule that takes what the function sends and shapes it into Microsoft's own table for GuardDuty.
# It uses 01-platform's endpoint.
module "findings_rule" {
  count = local.push ? 1 : 0

  source  = "libre-devops/data-collection/azurerm"
  version = "~> 5.2"

  resource_group_id = module.rg[0].ids[local.resource_group_name]
  location          = var.location
  tags              = merge(module.tags.tags, { "hidden-title" = "${local.finding_table} ingestion" })

  data_collection_rules = {
    (local.findings_rule_name) = {
      description                 = "Shapes GuardDuty's findings, as AWS sends them, into ${local.finding_table}."
      data_collection_endpoint_id = data.azurerm_monitor_data_collection_endpoint.platform.id

      stream_declarations = {
        (local.finding_stream) = {
          columns = [{ name = "detail", type = "dynamic" }]
        }
      }

      destinations = {
        log_analytics = [
          { name = "sentinel", workspace_resource_id = data.azurerm_log_analytics_workspace.sentinel.id }
        ]
      }

      data_flows = [
        {
          streams       = [local.finding_stream]
          destinations  = ["sentinel"]
          transform_kql = local.finding_transform_kql
          output_stream = "Microsoft-${local.finding_table}"
        }
      ]
    }
  }
}

# The one thing the identity may do: send rows to this rule.
module "function_writes_findings" {
  count = local.push ? 1 : 0

  source  = "libre-devops/role-assignment/azurerm"
  version = "~> 5.3"

  role_assignments = {
    findings = {
      scope          = module.findings_rule[0].data_collection_rule_ids[local.findings_rule_name]
      principal_ids  = [module.identity[0].principal_ids[local.identity_name]]
      principal_type = "ServicePrincipal"
      role_names     = ["Monitoring Metrics Publisher"]
    }
  }
}

module "function_logs" {
  count = local.push ? 1 : 0

  source  = "libre-devops/cloudwatch-log-group/aws"
  version = "~> 6.0"

  region = var.aws_region
  tags   = module.aws_tags.tags

  log_groups = {
    (local.log_group_name) = { retention_in_days = 30 }
  }
}

# Where an event goes when the function has failed on it three times: here, for 14 days, and not lost.
module "failed_queue" {
  count = local.push ? 1 : 0

  source  = "libre-devops/sqs-queue/aws"
  version = "~> 6.1"

  region = var.aws_region
  tags   = module.aws_tags.tags

  queues = {
    (local.failed_queue_name) = {
      is_dead_letter_queue      = true
      message_retention_seconds = 1209600
    }
  }
}

# The function runs as this role. It can write its own log, ask AWS for a token that only Microsoft's
# token exchange accepts, and put an event it could not deliver on the queue above.
module "function_role" {
  count = local.push ? 1 : 0

  source  = "libre-devops/iam-role/aws"
  version = "~> 6.1"

  tags = module.aws_tags.tags

  roles = {
    (local.function_role_name) = {
      description = "Execution role of ${local.function_name}."
      trust       = { services = ["lambda.amazonaws.com"] }

      inline_policies = {
        write-its-log = {
          statements = {
            WriteToTheLogGroup = {
              actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
              resources = [module.function_logs[0].arns_with_wildcard[local.log_group_name]]
            }
          }
        }
        ask-for-a-token  = { json = local.token_policy }
        keep-what-failed = { json = module.failed_queue[0].send_policy_json_by_queue[local.failed_queue_name] }
      }
    }
  }
}

# The function's code, zipped where the plan runs. The same file gives the same zip on any machine.
data "archive_file" "function" {
  count = local.push ? 1 : 0

  type             = "zip"
  source_file      = "${path.module}/function/push_to_sentinel.py"
  output_path      = "${path.module}/.build/push_to_sentinel.zip"
  output_file_mode = "0644"
}

module "function" {
  count = local.push ? 1 : 0

  source  = "libre-devops/lambda-function/aws"
  version = "~> 6.0"

  region = var.aws_region
  tags   = module.aws_tags.tags

  functions = {
    (local.function_name) = {
      description = "Sends each event it is given to Microsoft Sentinel."
      role_arn    = module.function_role[0].arns[local.function_role_name]

      filename         = data.archive_file.function[0].output_path
      source_code_hash = data.archive_file.function[0].output_base64sha256
      runtime          = "python3.14"
      handler          = "push_to_sentinel.handler"
      timeout          = 30

      logging_config = { log_group = module.function_logs[0].names[local.log_group_name] }

      environment = {
        variables = {
          AZURE_TENANT_ID   = data.azurerm_client_config.current.tenant_id
          AZURE_CLIENT_ID   = module.identity[0].client_ids[local.identity_name]
          SENTINEL_ENDPOINT = data.azurerm_monitor_data_collection_endpoint.platform.logs_ingestion_endpoint
          SENTINEL_RULE     = module.findings_rule[0].data_collection_rule_immutable_ids[local.findings_rule_name]
          SENTINEL_STREAM   = local.finding_stream
        }
      }

      # AWS runs the function again twice when it fails, then keeps the event.
      event_invoke_config = {
        destination_config = { on_failure = { destination = module.failed_queue[0].arns[local.failed_queue_name] } }
      }
    }
  }
}

# The rule that picks GuardDuty's findings out of the account's events and hands each to the function.
# GuardDuty has to be on for there to be any: it is billed, and usually switched on for a whole
# organisation, so this stack leaves it as it finds it.
module "findings" {
  count = local.push ? 1 : 0

  source  = "libre-devops/eventbridge/aws"
  version = "~> 6.0"

  region = var.aws_region
  tags   = module.aws_tags.tags

  rules = {
    (local.event_rule_name) = {
      description   = "GuardDuty's findings, to Microsoft Sentinel."
      event_pattern = local.finding_pattern

      targets = {
        push-to-sentinel = {
          arn               = module.function[0].arns[local.function_name]
          lambda_permission = true
        }
      }
    }
  }
}
