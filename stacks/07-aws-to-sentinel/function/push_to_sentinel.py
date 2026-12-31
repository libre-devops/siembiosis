"""Send each event Amazon EventBridge hands this function to Microsoft Sentinel.

Microsoft Sentinel is the destination, and this is a push: AWS opens the connection. The function posts
the event, as EventBridge gave it, to the Logs Ingestion API of a data collection rule, and the rule's
KQL shapes it. Nothing is shaped here.

No secret is stored. The function asks AWS STS for a token that says which role it runs as. Microsoft
Entra ID exchanges that token for one as a managed identity, which trusts this account's issuer and
this role and nothing else, and the data collection endpoint takes the events with it.

It needs nothing that is not in the Python runtime AWS Lambda provides.
"""

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

import boto3

# The audience Microsoft Entra ID expects in a token it is asked to exchange, and what the exchanged
# token is for: Azure Monitor, which the Logs Ingestion API belongs to.
EXCHANGE_AUDIENCE = "api://AzureADTokenExchange"
MONITOR_SCOPE = "https://monitor.azure.com/.default"
SIGN_IN = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
API_VERSION = "2023-01-01"

# AWS's token is used once, at once, so it is asked for with the shortest life AWS gives.
AWS_TOKEN_SECONDS = 60
# A token from Microsoft is kept until this long before it expires.
REFRESH_BEFORE_SECONDS = 300
TIMEOUT_SECONDS = 20

_kept = {"token": None, "expires": 0.0}


def setting(name):
    """One setting the stack gives the function. A function without it says which, and stops."""
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"The function has no {name}: 07-aws-to-sentinel sets it.")
    return value


def answered(request):
    """The body Microsoft answers a request with. A refusal is raised with its status and what was said."""
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as answer:  # noqa: S310 (the address is the stack's)
            return answer.read().decode()
    except urllib.error.HTTPError as refused:
        with refused:
            said = refused.read().decode(errors="replace")[:500]
        raise RuntimeError(f"{urllib.parse.urlsplit(request.full_url).hostname} answered {refused.code}: {said}") from None


def aws_token(sts=None):
    """A token from AWS STS that names the role this function runs as, for Microsoft Entra ID alone."""
    # The global endpoint of AWS STS does not give this token: only a Region's does.
    region = setting("AWS_REGION")
    sts = sts or boto3.client("sts", region_name=region, endpoint_url=f"https://sts.{region}.amazonaws.com")
    return sts.get_web_identity_token(
        Audience=[EXCHANGE_AUDIENCE], SigningAlgorithm="RS256", DurationSeconds=AWS_TOKEN_SECONDS
    )["WebIdentityToken"]


def azure_token(now=None, sts=None):
    """A token for Azure Monitor as the managed identity, kept until it is about to expire."""
    now = time.time() if now is None else now
    if _kept["token"] and now < _kept["expires"] - REFRESH_BEFORE_SECONDS:
        return _kept["token"]
    form = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": setting("AZURE_CLIENT_ID"),
        "scope": MONITOR_SCOPE,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": aws_token(sts),
    }).encode()
    request = urllib.request.Request(SIGN_IN.format(tenant=setting("AZURE_TENANT_ID")), form, method="POST")
    given = json.loads(answered(request))
    _kept.update(token=given["access_token"], expires=now + int(given["expires_in"]))
    return _kept["token"]


def address():
    """Where the data collection rule takes this function's stream."""
    endpoint, rule, stream = (setting(name) for name in ("SENTINEL_ENDPOINT", "SENTINEL_RULE", "SENTINEL_STREAM"))
    return f"{endpoint.rstrip('/')}/dataCollectionRules/{rule}/streams/{stream}?api-version={API_VERSION}"


def handler(event, context=None, sts=None):
    """Post what EventBridge sent. A failure is raised, so that AWS Lambda tries the event again."""
    events = event if isinstance(event, list) else [event]
    request = urllib.request.Request(
        address(), json.dumps(events).encode(), method="POST",
        headers={"Authorization": f"Bearer {azure_token(sts=sts)}", "Content-Type": "application/json"},
    )
    answered(request)
    return {"sent": len(events)}
