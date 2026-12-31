#!/usr/bin/env bash
# Says whether anything 01-platform or 07-aws-to-sentinel builds for a workspace is still there, in
# Azure or in AWS, and fails if so. .github/workflows/prove-aws.yml runs it after its destroy.
#
#   scripts/check_aws_proof_gone.sh aws
#
# It needs the Azure CLI and the AWS CLI, both signed in. Each thing is asked for by the name the
# stacks give it. Nothing either cloud answers is printed, only the names of what was found.
#
# With TOKENS_SWITCHED_ON=true, the run that built it also had the AWS account start giving out web
# identity tokens, and the account still doing so counts as something left.
set -euo pipefail

workspace="${1:?Usage: check_aws_proof_gone.sh <workspace>}"
short="${TF_VAR_short:-sym}"
loc="${TF_VAR_loc:-uks}"
aws_loc="${TF_VAR_aws_loc:-euw2}"
region="${TF_VAR_aws_region:-${AWS_REGION:-eu-west-2}}"
stem="${short}-${aws_loc}-${workspace}"
left=()

# In Azure, both stacks keep everything in resource groups named for the workspace.
while IFS= read -r group; do
  [ -n "$group" ] && left+=("resource group $group")
done < <(az group list --query "[?starts_with(name, 'rg-${short}-${loc}-${workspace}-')].name" --output tsv --only-show-errors)

# In AWS each answers when it is there, and refuses when it is not.
there() { "$@" > /dev/null 2>&1; }

there aws cloudtrail get-trail --region "$region" --name "trail-${stem}-001" && left+=("trail trail-${stem}-001")
there aws sqs get-queue-url --region "$region" --queue-name "sqs-${stem}-cloudtrail" && left+=("queue sqs-${stem}-cloudtrail")
there aws sqs get-queue-url --region "$region" --queue-name "sqs-${stem}-cloudtrail-dlq" && left+=("queue sqs-${stem}-cloudtrail-dlq")
there aws sqs get-queue-url --region "$region" --queue-name "sqs-${stem}-push-failed" && left+=("queue sqs-${stem}-push-failed")
there aws lambda get-function --region "$region" --function-name "lambda-${stem}-push-to-sentinel" && left+=("function lambda-${stem}-push-to-sentinel")
there aws events describe-rule --region "$region" --name "rule-${stem}-guardduty" && left+=("rule rule-${stem}-guardduty")
there aws iam get-role --role-name "OIDC_${short}-${workspace}-sentinel" && left+=("role OIDC_${short}-${workspace}-sentinel")
there aws iam get-role --role-name "role-${short}-${workspace}-push-to-sentinel" && left+=("role role-${short}-${workspace}-push-to-sentinel")

# A bucket's name ends in letters worked out from the account, so it is looked for by how it starts.
buckets="$(aws s3api list-buckets --query "Buckets[?starts_with(Name, 's3-${stem}-cloudtrail-')].Name" --output text 2> /dev/null || true)"
[ -n "$buckets" ] && [ "$buckets" != "None" ] && left+=("bucket $buckets")

groups="$(aws logs describe-log-groups --region "$region" --log-group-name-prefix "/${short}/${workspace}/lambda/push-to-sentinel" --query "logGroups[].logGroupName" --output text 2> /dev/null || true)"
[ -n "$groups" ] && [ "$groups" != "None" ] && left+=("log group $groups")

# Microsoft's identity provider, which the pull route makes unless the account had it already. Its ARN
# holds the account's id, so only whether there is one is read.
providers="$(aws iam list-open-id-connect-providers --query "length(OpenIDConnectProviderList[?contains(Arn, 'sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d')])" --output text 2> /dev/null || echo 0)"
[ "$providers" != "0" ] && [ "${TF_VAR_aws_microsoft_provider_exists:-false}" != "true" ] && left+=("Microsoft's identity provider in IAM")

if [ "${TOKENS_SWITCHED_ON:-false}" = "true" ] && there aws iam get-outbound-web-identity-federation-info; then
  left+=("the AWS account still gives out web identity tokens, which this run switched on")
fi

if [ "${#left[@]}" -gt 0 ]; then
  printf 'Still there: %s\n' "${left[@]}" >&2
  exit 1
fi
echo "Nothing of ${workspace} is left in Azure or in AWS."
