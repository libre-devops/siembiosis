# 07-aws-to-sentinel

This stack makes AWS a source for Microsoft Sentinel, by both of the methods a source can use. With
**pull**, Microsoft Sentinel's own connector fetches CloudTrail's log files from a bucket in AWS. With
**push**, a function in AWS sends each of GuardDuty's findings to Azure as it is raised. The two are
examples to build on: the same trail, queue and connector carry any log AWS writes to a bucket, and the
same rule and function carry any event AWS puts on EventBridge.

It is the one stack that builds in two clouds. It is left out of every run until `aws_method` is set,
so an estate without AWS needs no AWS account and no sign-in to one.

## What it deploys

In AWS, for the pull route:

| Resource | Module | Notes |
| --- | --- | --- |
| Trail `trail-<short>-<aws_loc>-<env>-001` | `libre-devops/cloudtrail/aws` | Management events of every Region, with log file validation. |
| Bucket `s3-<short>-<aws_loc>-<env>-cloudtrail-<suffix>` | `libre-devops/s3-bucket/aws` | Private, encrypted, TLS only. It tells the queue of each new log file, and deletes a file after `aws_log_file_days`. |
| Queue `sqs-<short>-<aws_loc>-<env>-cloudtrail` | `libre-devops/sqs-queue/aws` | One message for each log file, kept for 14 days, with a dead-letter queue beside it. |
| Microsoft's identity provider | `libre-devops/iam-oidc-provider/aws` | What Microsoft Sentinel signs in to AWS through. An account holds one, so an existing one is read and not made again. |
| Role `OIDC_<short>-<env>-sentinel` | `libre-devops/iam-role/aws` | What Microsoft Sentinel works as. It can read the queue and fetch the bucket's files, and nothing else. |

In AWS, for the push route:

| Resource | Module | Notes |
| --- | --- | --- |
| Rule `rule-<short>-<aws_loc>-<env>-guardduty` | `libre-devops/eventbridge/aws` | Selects GuardDuty's findings from the account's events and invokes the function. |
| Function `lambda-<short>-<aws_loc>-<env>-push-to-sentinel` | `libre-devops/lambda-function/aws` | [function/push_to_sentinel.py](function/push_to_sentinel.py): posts each event to the Logs Ingestion API. |
| Role `role-<short>-<env>-push-to-sentinel` | `libre-devops/iam-role/aws` | The function's role. It can write its log, request a token for Microsoft, and queue an event it could not deliver. |
| Log group `/<short>/<env>/lambda/push-to-sentinel` | `libre-devops/cloudwatch-log-group/aws` | The function's log, kept for 30 days. |
| Queue `sqs-<short>-<aws_loc>-<env>-push-failed` | `libre-devops/sqs-queue/aws` | Holds an event the function failed to deliver three times, for 14 days. |

In Azure:

| Resource | Module | Notes |
| --- | --- | --- |
| Data connector `aws-cloudtrail` | `libre-devops/sentinel-data-connector/azurerm` | Pull. Sentinel's Amazon Web Services S3 connector, set to the role, the queue and the table `AWSCloudTrail`. |
| Resource group `rg-<short>-<loc>-<env>-007` | `libre-devops/rg/azurerm` | Push. Contains the two resources below. |
| Managed identity `id-<short>-<loc>-<env>-007` | `libre-devops/user-assigned-managed-identity/azurerm` | Push. Who the function is in Azure, with a federated credential for the function's role. |
| Data collection rule `dcr-<short>-<loc>-<env>-007` | `libre-devops/data-collection/azurerm` | Push. Shapes a finding into the table `AWSGuardDuty`. |
| `Monitoring Metrics Publisher` on the rule | `libre-devops/role-assignment/azurerm` | Push. The identity's only permission. |

The stack looks up the workspace and the data collection endpoint by name, as the other stacks look
each other up.

## How it works

### Pull

CloudTrail writes a compressed log file to the bucket every few minutes. The bucket sends a message to
the queue for each one. Microsoft Sentinel's connector reads the queue, fetches the file the message
names, writes its events to `AWSCloudTrail`, and deletes the message. Nothing in AWS runs code, and
AWS never connects to Azure: Microsoft Sentinel opens every connection.

Microsoft Sentinel holds no AWS key. It signs in to AWS with a token from Microsoft's own identity
provider, and AWS hands it the role under three conditions, all of which the stack sets:

- the token comes from Microsoft's provider for Sentinel, with Sentinel's audience;
- the role's name starts with `OIDC_`, which is the only kind of role the connector accepts;
- the session is named `MicrosoftSentinel_<workspace id>`, so another tenant's Sentinel is refused.

The connector takes one kind of log from one queue. To add VPC flow logs or CloudWatch logs, add a
queue and a connector for each, to the tables `AWSVPCFlow` and `AWSCloudWatch`.

### Push

GuardDuty puts each finding on EventBridge. The rule selects them and invokes the function, which posts
the event unchanged to the data collection rule. The rule's
[KQL](queries/guardduty-finding.kql) shapes the finding into `AWSGuardDuty`, the table Microsoft
Sentinel's own connector writes, so the same analytics rules, hunting queries and workbooks read a
finding whichever way it arrived. AWS opens the connection. GuardDuty sends a new finding to EventBridge
in near real time, and a repeat of the same finding every six hours unless that frequency is changed.

The function stores no secret. It asks AWS for a short-lived token that names the role it runs as, and
Microsoft Entra ID exchanges that token for one as the managed identity. The identity trusts this AWS
account's issuer and this one role, and its only permission is to send rows to the one rule. The role
in AWS can request a token only for Microsoft's token exchange.

AWS runs the function again twice when it fails. An event that fails three times goes to the
`push-failed` queue, where it is kept for 14 days.

The function is not specific to GuardDuty. To send another kind of event, add a rule for it in AWS and
a stream and a data flow for it in Azure.

[The design](../../docs/design.md#aws-to-sentinel) explains the choice between the two methods.

## Prerequisites

- [01-platform](../01-platform/README.md), already applied in the same environment.
- A sign-in to AWS as well as to Azure, wherever the stack is planned or applied. On a workstation that
  is `aws login` or `AWS_PROFILE`. The [Deploy](../../.github/workflows/deploy.yml) workflow signs in
  with OpenID Connect. `ldo-siem` stops before it plans anything when the sign-in is missing.
- For the push route, the AWS account must give out web identity tokens. This is one setting for the
  whole account, so the stack reads it and does not change it. Switch it on with
  `outbound_web_identity_federation = true` in `libre-devops/account-baseline/aws`, or with
  `aws iam enable-outbound-web-identity-federation`. The plan fails with that instruction when it is off.
- For the push route to carry anything, GuardDuty must be enabled in the Region. GuardDuty is billed,
  and is usually enabled for a whole organisation, so the stack leaves it as it finds it.
- Where the account already trusts Microsoft's identity provider, which Microsoft Defender for Cloud
  also uses, set `aws_microsoft_provider_exists` and add Sentinel's audience,
  `api://1462b192-27f7-4cb9-8523-0f4ecb54b47e`, to that provider.

## Deployment

Choose the method, then apply the stack:

```sh
./ldo-siem set aws_method both
./ldo-siem apply aws-to-sentinel
./ldo-siem prove aws
```

`./ldo-siem prove aws` tests each route that was built. For pull it makes one marked call to AWS and
waits for CloudTrail's record of it in `AWSCloudTrail`. For push it invokes the function with a marked
finding of its own, of the lowest severity, and waits for it in `AWSGuardDuty`. It sends both before it
waits for either, and waits up to 30 minutes, because CloudTrail writes a log file about five minutes
after a call, and up to fifteen.

`./ldo-siem unset aws_method` excludes the stack from every later apply and removes nothing. Destroy it
with `./ldo-siem destroy aws-to-sentinel`. `./ldo-siem destroy` of every stack removes it as well while
it is still built, whether or not the setting is still there, so that nothing is left behind.

The [Prove AWS](../../.github/workflows/prove-aws.yml) workflow does all of this in an environment of
its own: it applies the platform and this stack, proves each route, destroys both, and fails if
anything is left.

## Settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `aws_method` | `both` | `pull`, `push` or `both`. `ldo-siem` excludes the stack until it is stored. |
| `aws_region`, `aws_loc` | `eu-west-2`, `euw2` | The AWS Region and its code in names. The trail records every Region. The rule sees the findings of this Region. |
| `aws_log_file_days` | `30` | How long a log file stays in the bucket. Microsoft Sentinel has usually read it within minutes. |
| `aws_keep_log_files_on_destroy` | `false` | `true` keeps the bucket's files, and a destroy then stops at a bucket that is not empty. Left `false`, a destroy empties the bucket, and the bucket module says so at every plan. |
| `aws_microsoft_provider_exists` | `false` | `true` where the account already holds Microsoft's identity provider. |
| `short`, `loc`, `location` | `sym`, `uks`, `uksouth` | The name prefix, the Azure region code and the Azure region. Keep them identical in every stack. |

## Operations

### When nothing arrives by pull

Check the queue first. Messages that accumulate mean Microsoft Sentinel is not reading: open the
connector's page in Microsoft Sentinel, which reports what it could not do. An empty queue with files
in the bucket means the bucket's notification is not reaching the queue. Messages in the dead-letter
queue name files Microsoft Sentinel took five times and could not finish.

### When nothing arrives by push

The function's log group records each failure with the address that refused and what it said. A
refusal from `login.microsoftonline.com` is the sign-in: the account's issuer or the role no longer
matches the identity's federated credential. A refusal from the ingestion endpoint is the rule or the
role assignment. The table `DCRLogErrors` in the workspace holds any row the rule could not write.
Events that failed three times are in the `push-failed` queue.

## Cost

AWS's prices were read from its price lists on 31 December 2026, in US dollars:

| Service | Price |
| --- | --- |
| CloudTrail | The first copy of an account's management events is free. A second trail of the same events is $2.00 for 100,000 events. |
| S3 | Storage for `aws_log_file_days`, and $0.0004 for 1,000 fetches. |
| SQS, Lambda | Within the monthly free allowance of 1 million requests each, at this volume. |
| EventBridge | No charge for the events of AWS's own services. |
| GuardDuty | Billed by AWS for what it analyses, whether or not its findings are sent anywhere. |

In Azure, `AWSCloudTrail` and `AWSGuardDuty` are billed as the workspace's other analytics tables are,
by the gigabyte. The managed identity, the data collection rule and the connector have no charge.
