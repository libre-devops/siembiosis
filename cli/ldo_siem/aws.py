"""AWS as a source for Microsoft Sentinel: whether this machine can reach AWS, and what a proof sends.

    ldo-siem set aws_method both       pull, push or both: until it is set, 07-aws-to-sentinel is left out
    ldo-siem apply aws-to-sentinel
    ldo-siem prove aws

07-aws-to-sentinel builds in AWS as well as in Azure, so a run that takes it has to be signed in to both.
On a workstation that is `aws login`, or AWS_PROFILE. In a pipeline it is a role assumed with OpenID
Connect, which .github/workflows/deploy.yml does. Nothing here keeps a key, and nothing AWS answers is
printed but what a function complains of.
"""

import datetime
import json
import os
import pathlib
import shutil
import subprocess
import tempfile

from ldo_siem import estate

# What says a sign-in is there, on a machine without the AWS CLI to ask.
SIGNS = ("AWS_ACCESS_KEY_ID", "AWS_PROFILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI")
FILES = ("credentials", "config")

TRAIL = """union isfuzzy=true
    (datatable (TimeGenerated: datetime, EventName: string, UserAgent: string) []),
    (AWSCloudTrail | project TimeGenerated, EventName, UserAgent)
| where UserAgent contains "{mark}"
| project TimeGenerated, EventName
| take 1"""

FINDINGS = """union isfuzzy=true
    (datatable (TimeGenerated: datetime, Id: string, Title: string, Severity: int) []),
    (AWSGuardDuty | project TimeGenerated, Id, Title, Severity)
| where Id == "{mark}"
| project TimeGenerated, Title, Severity
| take 1"""


# What 07-aws-to-sentinel calls Sentinel's connector, and the version of Sentinel's API that knows its kind.
CONNECTOR = "aws-cloudtrail"
CONNECTORS = "2022-10-01-preview"


class Refused(SystemExit):
    """The AWS CLI said no. Left alone it ends the command with what AWS said."""


def cli(*arguments, marked=None):
    """What the AWS CLI answers, parsed. A mark goes out with the call, where CloudTrail records it."""
    environment = {**os.environ, "AWS_SDK_UA_APP_ID": marked} if marked else None
    done = subprocess.run(["aws", *arguments, "--output", "json"], capture_output=True, text=True, check=False, env=environment)
    if done.returncode:
        raise Refused(done.stderr.strip() or f"aws {arguments[0]} failed.")
    return json.loads(done.stdout) if done.stdout.strip() else None


def there():
    """Whether the AWS CLI is on this machine."""
    return bool(shutil.which("aws"))


def signed_in():
    """Whether this machine is signed in to AWS. The AWS CLI is asked where it is here. Without it, a
    profile, a key or a role in the environment is taken as a sign-in, and Terraform finds out."""
    if there():
        try:
            cli("sts", "get-caller-identity")
        except Refused:
            return False
        return True
    return any(os.environ.get(name) for name in SIGNS) or any((pathlib.Path.home() / ".aws" / name).exists() for name in FILES)


def ready(stack):
    """Stop a run that takes the AWS stack on a machine that is not signed in to AWS, before anything is planned."""
    if not signed_in():
        raise SystemExit(
            f"{stack} builds in AWS as well as in Azure, and this machine is not signed in to AWS.\n"
            "Sign in with `aws login`, or set AWS_PROFILE, and run it again. The Deploy workflow signs in by itself, with OpenID Connect.\n"
            f"To leave AWS out here: `ldo-siem unset aws_method`."
        )


def remains(names):
    """Whether what 07-aws-to-sentinel builds in Azure is there: the push route's resource group, or the
    pull route's connector. A destroy of all asks, so that a stack built before its method was taken
    away is not left behind. False where Azure will not say."""
    try:
        if estate.az("group", "exists", "--name", names.aws_group, text=True) == "true":
            return True
        found = estate.az(
            "rest", "--method", "get", "--url",
            f"https://management.azure.com/subscriptions/{estate.subscription()}/resourceGroups/{names.platform_group}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{names.workspace_name}"
            f"/providers/Microsoft.SecurityInsights/dataConnectors?api-version={CONNECTORS}",
        )
    except estate.Refused:
        return False
    return any(one.get("name") == CONNECTOR for one in (found or {}).get("value", []))


def finding(marked, region, now=None):
    """A finding as GuardDuty writes one, inside the event EventBridge wraps it in. It is ldo-siem's own,
    of the lowest severity, and belongs to no account."""
    at = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    account = "000000000000"
    return {
        "version": "0",
        "id": marked,
        "detail-type": "GuardDuty Finding",
        "source": "ldo-siem.proof",
        "account": account,
        "time": at,
        "region": region,
        "resources": [],
        "detail": {
            "schemaVersion": "2.0",
            "accountId": account,
            "region": region,
            "partition": "aws",
            "id": marked,
            "arn": f"arn:aws:guardduty:{region}:{account}:detector/ldo-siem/finding/{marked}",
            "type": "Proof:Siembiosis/RouteCarries",
            "resource": {"resourceType": "None"},
            "service": {"serviceName": "guardduty", "detectorId": "ldo-siem", "count": 1, "archived": False},
            "severity": 1,
            "createdAt": at,
            "updatedAt": at,
            "title": f"ldo-siem proof {marked}",
            "description": "Sent by `ldo-siem prove aws` to show that the push route carries. It is not a finding of GuardDuty's.",
        },
    }


def handed(names, event):
    """Hand the function an event and wait for its answer. What it complained of, or nothing."""
    with tempfile.TemporaryDirectory() as folder:
        said = pathlib.Path(folder) / "answer.json"
        answer = cli(
            "lambda", "invoke", "--function-name", names.aws_function, "--region", names.aws_region,
            "--cli-binary-format", "raw-in-base64-out", "--payload", json.dumps(event), str(said),
        )
        if not (answer or {}).get("FunctionError"):
            return None
        try:
            return json.loads(said.read_text(encoding="utf-8")).get("errorMessage") or "the function failed and did not say why"
        except (OSError, ValueError, AttributeError):
            return "the function failed and did not say why"
