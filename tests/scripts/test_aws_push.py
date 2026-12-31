#!/usr/bin/env python3
"""Tests for the function that pushes AWS events to Microsoft Sentinel. AWS and Microsoft are played
by functions, so nothing is signed in to.

Run: python3 -m unittest discover -s tests/scripts
"""

import importlib.util
import io
import json
import pathlib
import re
import sys
import types
import unittest
import unittest.mock
import urllib.error
import urllib.parse

REPOSITORY = pathlib.Path(__file__).resolve().parent.parent.parent
FUNCTION = REPOSITORY / "stacks" / "07-aws-to-sentinel" / "function" / "push_to_sentinel.py"

# The runtime has boto3, and a workstation need not.
sys.modules.setdefault("boto3", types.SimpleNamespace(client=lambda name: None))
spec = importlib.util.spec_from_file_location("push_to_sentinel", FUNCTION)
push = importlib.util.module_from_spec(spec)
spec.loader.exec_module(push)

SETTINGS = {
    "AWS_REGION": "eu-west-2",
    "AZURE_TENANT_ID": "11111111-1111-1111-1111-111111111111",
    "AZURE_CLIENT_ID": "22222222-2222-2222-2222-222222222222",
    "SENTINEL_ENDPOINT": "https://dce-example.uksouth-1.ingest.monitor.azure.com/",
    "SENTINEL_RULE": "dcr-0123456789abcdef0123456789abcdef",
    "SENTINEL_STREAM": "Custom-AwsFindings",
}
FINDING = {"id": "abc", "source": "aws.guardduty", "detail-type": "GuardDuty Finding", "time": "2027-01-01T00:00:00Z", "detail": {"severity": 5}}


class Sts:
    """Plays AWS STS, and keeps what it was asked."""

    def __init__(self):
        self.asked = []

    def get_web_identity_token(self, **asked):
        self.asked.append(asked)
        return {"WebIdentityToken": f"aws-token-{len(self.asked)}"}


# The two hosts the function calls, whole: where it signs in, and the endpoint the settings name.
SIGN_IN = "login.microsoftonline.com"
ENDPOINT = urllib.parse.urlsplit(SETTINGS["SENTINEL_ENDPOINT"]).hostname


class Microsoft:
    """Plays Microsoft Entra ID and the data collection endpoint, and keeps each request."""

    def __init__(self, refuse=None, expires_in=3600):
        self.requests, self.refuse, self.expires_in = [], refuse, expires_in

    def __call__(self, request, timeout=None):
        self.requests.append(request)
        host = self.host(request)
        if self.refuse and host == self.refuse[0]:
            raise urllib.error.HTTPError(request.full_url, self.refuse[1], "refused", {}, io.BytesIO(b'{"error": "no"}'))
        signs_in = host == SIGN_IN
        body = json.dumps({"access_token": f"azure-token-{len(self.to(SIGN_IN))}", "expires_in": self.expires_in}) if signs_in else ""
        return io.BytesIO(body.encode())

    @staticmethod
    def host(request):
        return urllib.parse.urlsplit(request.full_url).hostname

    def to(self, host):
        """The requests made to exactly this host."""
        return [request for request in self.requests if self.host(request) == host]


class Push(unittest.TestCase):
    def setUp(self):
        push._kept.update(token=None, expires=0.0)
        self.sts, self.microsoft = Sts(), Microsoft()
        for patch in (
            unittest.mock.patch.dict(push.os.environ, SETTINGS, clear=True),
            unittest.mock.patch.object(push.urllib.request, "urlopen", lambda request, timeout=None: self.microsoft(request, timeout)),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_event_is_posted_to_the_rules_stream_as_eventbridge_gave_it(self):
        self.assertEqual(push.handler(FINDING, sts=self.sts), {"sent": 1})
        (sent,) = self.microsoft.to(ENDPOINT)
        self.assertEqual(
            sent.full_url,
            "https://dce-example.uksouth-1.ingest.monitor.azure.com/dataCollectionRules/dcr-0123456789abcdef0123456789abcdef/streams/Custom-AwsFindings?api-version=2023-01-01",
        )
        # The Logs Ingestion API takes an array, and the rule's KQL does the shaping.
        self.assertEqual(json.loads(sent.data), [FINDING])
        self.assertEqual(sent.get_header("Authorization"), "Bearer azure-token-1")
        self.assertEqual(sent.get_header("Content-type"), "application/json")

    def test_awss_token_is_exchanged_for_one_as_the_managed_identity_and_no_secret_is_sent(self):
        push.handler(FINDING, sts=self.sts)
        self.assertEqual(self.sts.asked, [{"Audience": ["api://AzureADTokenExchange"], "SigningAlgorithm": "RS256", "DurationSeconds": 60}])
        (asked,) = self.microsoft.to(SIGN_IN)
        self.assertEqual(asked.full_url, "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/v2.0/token")
        form = dict(urllib.parse.parse_qsl(asked.data.decode()))
        self.assertEqual(form, {
            "grant_type": "client_credentials",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "scope": "https://monitor.azure.com/.default",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": "aws-token-1",
        })

    def test_the_token_is_asked_of_the_regions_own_sts_and_never_the_global_one(self):
        made = []
        with unittest.mock.patch.object(push.boto3, "client", lambda name, **given: made.append((name, given)) or self.sts):
            push.handler(FINDING)
        self.assertEqual(made, [("sts", {"region_name": "eu-west-2", "endpoint_url": "https://sts.eu-west-2.amazonaws.com"})])

    def test_microsofts_token_is_kept_until_it_is_about_to_expire(self):
        push.handler(FINDING, sts=self.sts)
        push.handler(FINDING, sts=self.sts)
        self.assertEqual(len(self.sts.asked), 1)
        self.assertEqual(len(self.microsoft.to(ENDPOINT)), 2)
        # Within five minutes of its end it is asked for again.
        push._kept["expires"] = push.time.time() + 200
        push.handler(FINDING, sts=self.sts)
        self.assertEqual(len(self.sts.asked), 2)
        self.assertEqual(self.microsoft.to(ENDPOINT)[-1].get_header("Authorization"), "Bearer azure-token-2")

    def test_several_events_are_sent_as_they_came(self):
        self.assertEqual(push.handler([FINDING, FINDING], sts=self.sts), {"sent": 2})
        self.assertEqual(json.loads(self.microsoft.to(ENDPOINT)[0].data), [FINDING, FINDING])

    def test_a_refusal_is_raised_so_that_lambda_tries_again_and_names_no_token(self):
        for host in (SIGN_IN, ENDPOINT):
            push._kept.update(token=None, expires=0.0)
            self.microsoft = Microsoft(refuse=(host, 403))
            with self.assertRaisesRegex(RuntimeError, f"{re.escape(host)} answered 403") as raised:
                push.handler(FINDING, sts=self.sts)
            self.assertNotIn("token-", str(raised.exception))

    def test_a_function_without_a_setting_says_which(self):
        del push.os.environ["SENTINEL_RULE"]
        with self.assertRaisesRegex(RuntimeError, "no SENTINEL_RULE"):
            push.handler(FINDING, sts=self.sts)


if __name__ == "__main__":
    unittest.main()
