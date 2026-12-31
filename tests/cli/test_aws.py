#!/usr/bin/env python3
"""Tests for AWS as a source: when its stack is taken, the sign-in a run needs, and `ldo-siem prove aws`.
The AWS CLI is played by a function, as the Azure CLI is, so nothing is signed in to and nothing waits.

Run: python3 -m unittest discover -s tests/cli
"""

import json
import pathlib
import types
import unittest
import unittest.mock

import support
from ldo_siem import aws, estate, prove

MARK = "ldo-siem-proof-20261230t120000z"
SPLUNK = "01-platform,02-splunk,03-to-splunk,04-to-sentinel,05-observability,06-splunk-addons"
AWS = "07-aws-to-sentinel"


class Clock:
    """Time that passes only when something sleeps."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Clouds:
    """Plays both clouds' command lines: the AWS CLI here, and everything else as support.Azure does."""

    def __init__(self, *answers, signed_in=True, complains=(), applies=0):
        self.azure = support.Azure(*answers, applies=applies)
        self.signed_in, self.complains = signed_in, list(complains)
        self.aws, self.marks = [], []

    @property
    def applied(self):
        return self.azure.applied

    def __call__(self, command, env=None, **given):
        if command[0] != "aws":
            return self.azure(command, env=env, **given)
        self.aws.append(command[1:])
        self.marks.append((env or {}).get("AWS_SDK_UA_APP_ID"))
        if not self.signed_in:
            return types.SimpleNamespace(returncode=255, stdout="", stderr="Unable to locate credentials. You can configure credentials by running \"aws login\".")
        if command[1:3] == ["sts", "get-caller-identity"]:
            return types.SimpleNamespace(returncode=0, stdout=json.dumps({"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/somebody"}), stderr="")
        if command[1:3] == ["lambda", "invoke"]:
            complaint = self.complains.pop(0) if self.complains else None
            # The AWS CLI writes what the function answered to the file named last, before --output json.
            pathlib.Path(command[command.index("--output") - 1]).write_text(json.dumps({"errorMessage": complaint} if complaint else {"sent": 1}), encoding="utf-8")
            return types.SimpleNamespace(returncode=0, stdout=json.dumps({"StatusCode": 200, **({"FunctionError": "Unhandled"} if complaint else {})}), stderr="")
        raise AssertionError(f"nothing here answers: aws {' '.join(command[1:])[:200]}")


def workspace(clock, trail_after=None, finding_after=None):
    """A workspace where each row turns up once the clock has reached its moment, or never."""

    def answer(command):
        query = json.loads(command[command.index("--body") + 1])["query"]
        assert MARK in query, query
        for table, after, row in (
            ("AWSCloudTrail |", trail_after, {"TimeGenerated": "2026-12-30T12:06:00Z", "EventName": "GetCallerIdentity"}),
            ("AWSGuardDuty |", finding_after, {"TimeGenerated": "2026-12-30T12:00:00Z", "Title": f"ldo-siem proof {MARK}", "Severity": 1}),
        ):
            if table in query:
                return support.rows(row) if after is not None and clock.now >= after else support.rows()
        raise AssertionError(query)

    return (
        (("rest", "api.loganalytics.io"), answer),
        (("log-analytics", "workspace", "show"), "22222222-2222-2222-2222-222222222222"),
    )


class Source(support.Estate):
    """An estate on a machine that has the AWS CLI, unless a test says otherwise."""

    def setUp(self):
        super().setUp()
        self.clock = Clock()
        self.has_cli = True
        for patch in (
            unittest.mock.patch.object(aws.shutil, "which", lambda name: f"/usr/bin/{name}" if self.has_cli or name != "aws" else None),
            unittest.mock.patch.object(prove.time, "monotonic", self.clock.monotonic),
            unittest.mock.patch.object(prove.time, "sleep", self.clock.sleep),
            unittest.mock.patch.object(prove, "mark", lambda now=None: MARK),
        ):
            patch.start()
            self.addCleanup(patch.stop)


class Taken(Source):
    def test_aws_is_left_out_until_a_method_is_set(self):
        played = Clouds()
        self.ldo_siem("apply", azure=played)
        self.ldo_siem("destroy", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("apply", "01-platform,03-to-splunk,04-to-sentinel,05-observability"), ("destroy", SPLUNK)])
        # Nothing asked AWS anything: an estate without AWS needs no sign-in to it.
        self.assertEqual(played.aws, [])
        self.assertIn(f"{AWS}  (left out: aws_method is not set)", self.ldo_siem("stacks"))

    def test_a_method_takes_the_stack_and_hands_it_the_method(self):
        self.ldo_siem("set", "aws_method", "pull")
        played = Clouds()
        self.assertIn(f"{AWS}  (ldo-siem apply aws-to-sentinel)", self.ldo_siem("stacks"))
        self.ldo_siem("apply", azure=played)
        self.ldo_siem("plan", "aws-to-sentinel", azure=played)
        self.assertEqual(
            played.applied,
            [("apply", f"01-platform,03-to-splunk,04-to-sentinel,05-observability,{AWS}", {"aws_method": "pull"}), ("plan", AWS, {"aws_method": "pull"})],
        )

    def test_everything_is_all_once_aws_and_the_test_server_are_both_wanted(self):
        self.ldo_siem("set", "aws_method", "both")
        self.ldo_siem("set", "test_server_enabled", "true")
        played = Clouds((("vm", "get-instance-view"), "PowerState/running"))
        self.ldo_siem("plan", azure=played)
        self.ldo_siem("destroy", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("plan", "all"), ("destroy", "all")])

    def test_a_run_that_takes_aws_stops_before_anything_is_planned_where_aws_is_not_signed_in_to(self):
        self.ldo_siem("set", "aws_method", "both")
        played = Clouds(signed_in=False)
        for arguments in (("plan",), ("apply",), ("destroy",), ("apply", "aws-to-sentinel"), ("destroy", "aws-to-sentinel")):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(SystemExit, "builds in AWS as well as in Azure, and this machine is not signed in to AWS") as stopped:
                self.ldo_siem(*arguments, azure=played)
            self.assertIn("`aws login`", str(stopped.exception))
        self.assertEqual(played.applied, [])
        # A stack that builds nothing in AWS asks nothing of AWS.
        self.ldo_siem("apply", "platform", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("apply", "01-platform")])

    def test_what_aws_says_of_who_is_signed_in_is_never_printed(self):
        self.ldo_siem("set", "aws_method", "both")
        printed = self.ldo_siem("apply", "aws-to-sentinel", azure=Clouds())
        self.assertNotIn("111122223333", printed + self.said)

    def test_the_stack_is_not_applied_by_name_without_a_method(self):
        played = Clouds()
        with self.assertRaisesRegex(SystemExit, "aws_method is not set, which leaves 07-aws-to-sentinel out. `ldo-siem set aws_method both` takes it"):
            self.ldo_siem("apply", "aws-to-sentinel", azure=played)
        self.assertEqual(played.applied, [])

    def test_a_stack_built_before_the_method_was_taken_away_can_still_be_destroyed_by_name(self):
        played = Clouds()
        self.ldo_siem("destroy", "aws-to-sentinel", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("destroy", AWS)])
        # It builds in AWS whatever the settings say, so the sign-in is asked for all the same.
        self.assertEqual(played.aws, [["sts", "get-caller-identity", "--output", "json"]])

    def test_a_destroy_of_all_takes_a_stack_that_is_still_built_after_its_method_was_taken_away(self):
        connector = {"value": [{"name": "aws-cloudtrail", "kind": "AmazonWebServicesS3"}]}
        for what, answers in (
            ("the push route's resource group", ((("group", "exists"), "true"),)),
            ("the pull route's connector", ((("--method get", "dataConnectors?api-version"), connector),)),
        ):
            with self.subTest(what=what):
                played = Clouds(*answers)
                printed = self.ldo_siem("destroy", azure=played)
                self.assertIn("07-aws-to-sentinel is still built here, so it is destroyed too, though aws_method is no longer set.", printed)
                self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("destroy", "all")])
        # It still builds in AWS, so the run stops where AWS is not signed in to, before anything is destroyed.
        played = Clouds((("group", "exists"), "true"), signed_in=False)
        with self.assertRaisesRegex(SystemExit, "not signed in to AWS"):
            self.ldo_siem("destroy", azure=played)
        self.assertEqual(played.applied, [])

    def test_a_destroy_of_all_goes_on_without_aws_where_azure_will_not_say(self):
        played = Clouds((("group", "exists"), support.Refuse("Forbidden")))
        self.assertNotIn("still built", self.ldo_siem("destroy", azure=played))
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("destroy", SPLUNK)])
        self.assertEqual(played.aws, [])

    def test_a_method_that_is_neither_is_refused(self):
        self.ldo_siem("set", "aws_method", "sync")
        with self.assertRaisesRegex(SystemExit, "aws_method is sync. It has to be both, pull, push"):
            self.ldo_siem("stacks")

    def test_a_pipeline_is_told_to_sign_in_to_aws_only_for_the_aws_stack(self):
        self.assertEqual(self.ldo_siem("pipeline").splitlines()[-1], "SIEMBIOSIS_AWS=false")
        self.ldo_siem("set", "aws_method", "both")
        self.assertEqual(
            self.ldo_siem("pipeline").splitlines()[-2:],
            ['SIEMBIOSIS_STACKS=["platform", "to-splunk", "to-sentinel", "observability", "aws-to-sentinel"]', "SIEMBIOSIS_AWS=true"],
        )
        self.assertEqual(self.ldo_siem("pipeline", "platform").splitlines()[-1], "SIEMBIOSIS_AWS=false")
        self.assertEqual(self.ldo_siem("pipeline", "aws-to-sentinel").splitlines()[-2:], ['SIEMBIOSIS_STACKS=["aws-to-sentinel"]', "SIEMBIOSIS_AWS=true"])


class SignedIn(Source):
    def test_without_the_aws_cli_a_profile_or_a_key_is_taken_as_a_sign_in(self):
        self.has_cli = False
        with unittest.mock.patch.object(aws.pathlib.Path, "home", lambda: self.folder):
            self.assertFalse(aws.signed_in())
            for name in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_WEB_IDENTITY_TOKEN_FILE"):
                with self.subTest(name=name), unittest.mock.patch.dict(estate.os.environ, {name: "something"}):
                    self.assertTrue(aws.signed_in())
            (self.folder / ".aws").mkdir()
            (self.folder / ".aws" / "config").write_text("[default]\n", encoding="utf-8")
            self.assertTrue(aws.signed_in())


class Proved(Source):
    def prove(self, played, *arguments):
        return self.ldo_siem("prove", "aws", *arguments, azure=played)

    def test_both_routes_are_proved_with_one_mark(self):
        self.ldo_siem("set", "aws_method", "both")
        played = Clouds(*workspace(self.clock, trail_after=420, finding_after=450))
        printed = self.prove(played)
        self.assertEqual(self.ended, 0)
        self.assertIn(f"Made one call to AWS marked {MARK}.", printed)
        self.assertIn("It is in AWSCloudTrail after 7 minutes 0 seconds.", printed)
        self.assertIn("The pull route carries: CloudTrail recorded GetCallerIdentity, and Microsoft Sentinel fetched the log file.", printed)
        self.assertIn(f"The function sent the finding {MARK}.", printed)
        self.assertIn("The push route carries: the function signed in to Microsoft with a token from AWS, and the rule wrote the row.", printed)
        # The call CloudTrail is to record went out with the mark, to the Region the stack builds in.
        marked = [command for command, mark in zip(played.aws, played.marks) if mark == MARK]
        self.assertEqual(marked, [["sts", "get-caller-identity", "--region", "eu-west-2", "--output", "json"]])

    def test_the_function_is_handed_a_finding_that_says_it_is_a_proof(self):
        self.ldo_siem("set", "aws_method", "push")
        self.ldo_siem("set", "aws_region", "eu-west-1")
        self.ldo_siem("set", "aws_loc", "euw1")
        played = Clouds(*workspace(self.clock, finding_after=0))
        self.prove(played)
        invoke = next(command for command in played.aws if command[:2] == ["lambda", "invoke"])
        self.assertEqual(invoke[invoke.index("--function-name") + 1], "lambda-sym-euw1-dev-push-to-sentinel")
        self.assertEqual(invoke[invoke.index("--region") + 1], "eu-west-1")
        event = json.loads(invoke[invoke.index("--payload") + 1])
        self.assertEqual((event["detail-type"], event["detail"]["id"], event["detail"]["severity"]), ("GuardDuty Finding", MARK, 1))
        self.assertIn("It is not a finding of GuardDuty's.", event["detail"]["description"])
        # It belongs to no account, so no account's id is sent or kept.
        self.assertEqual(event["detail"]["accountId"], "000000000000")
        # push alone makes no marked call for CloudTrail.
        self.assertNotIn(MARK, played.marks)

    def test_a_function_whose_identity_is_not_known_yet_is_tried_again(self):
        self.ldo_siem("set", "aws_method", "push")
        played = Clouds(*workspace(self.clock, finding_after=0), complains=["login.microsoftonline.com answered 400: AADSTS70021: No matching federated identity record found"] * 3)
        printed = self.prove(played)
        self.assertEqual(self.ended, 0)
        self.assertIn("The function could not send it yet: login.microsoftonline.com answered 400: AADSTS70021", printed)
        self.assertEqual(printed.count("Trying again for up to 10 minutes"), 1)
        self.assertEqual(sum(command[:2] == ["lambda", "invoke"] for command in played.aws), 4)

    def test_a_function_that_never_gets_through_is_said_with_what_it_complained_of(self):
        self.ldo_siem("set", "aws_method", "push")
        played = Clouds(*workspace(self.clock), complains=["dce.ingest.monitor.azure.com answered 403: no"] * 100)
        self.prove(played)
        self.assertEqual(self.ended, 1)
        self.assertIn("could not send the finding: dce.ingest.monitor.azure.com answered 403: no", self.said)

    def test_a_route_that_does_not_carry_does_not_hide_the_other(self):
        self.ldo_siem("set", "aws_method", "both")
        played = Clouds(*workspace(self.clock, finding_after=0))
        printed = self.prove(played, "--wait", "20")
        self.assertEqual(self.ended, 1)
        self.assertIn("Waiting up to 20 minutes for CloudTrail's record of it in AWSCloudTrail, and for the finding in AWSGuardDuty.", printed)
        self.assertIn("CloudTrail's record has not arrived. CloudTrail writes a log file some five minutes after a call", self.said)
        self.assertIn("the queue sqs-sym-euw2-dev-cloudtrail holds messages nobody reads", self.said)
        self.assertIn("The push route carries", printed)
        # And the other way about.
        self.clock.now = 0.0
        self.prove(Clouds(*workspace(self.clock, trail_after=0)), "--wait", "1")
        self.assertEqual(self.ended, 1)
        self.assertIn("The finding has not arrived. The table DCRLogErrors", self.said)

    def test_both_are_sent_before_either_is_waited_for(self):
        self.ldo_siem("set", "aws_method", "both")
        played = Clouds(*workspace(self.clock, trail_after=420, finding_after=30))
        printed = self.prove(played)
        # AWS is asked only at the start, while its sign-in is sure to hold: nothing after the function is handed its finding.
        self.assertEqual([command[:2] for command in played.aws][-2:], [["sts", "get-caller-identity"], ["lambda", "invoke"]])
        self.assertLess(printed.index("The function sent the finding"), printed.index("Waiting up to 30 minutes"))
        # One wait for both, so the whole proof takes as long as the slower route and no longer.
        self.assertIn("It is in AWSGuardDuty after 30 seconds.", printed)
        self.assertIn("It is in AWSCloudTrail after 7 minutes 0 seconds.", printed)
        self.assertEqual(self.clock.now, 420)

    def test_a_function_that_cannot_send_still_leaves_the_pull_route_proved(self):
        self.ldo_siem("set", "aws_method", "both")
        played = Clouds(*workspace(self.clock, trail_after=0), complains=["sts.eu-west-2.amazonaws.com answered 403: no"] * 100)
        printed = self.prove(played)
        self.assertEqual(self.ended, 1)
        self.assertIn("Waiting up to 30 minutes for CloudTrail's record of it in AWSCloudTrail.", printed)
        self.assertIn("The pull route carries", printed)
        self.assertNotIn("AWSGuardDuty", printed)

    def test_it_waits_thirty_minutes_unless_told(self):
        self.ldo_siem("set", "aws_method", "pull")
        printed = self.prove(Clouds(*workspace(self.clock, trail_after=1500)))
        self.assertIn("Waiting up to 30 minutes for CloudTrail's record of it in AWSCloudTrail.", printed)
        self.assertIn("It is in AWSCloudTrail after 25 minutes 0 seconds.", printed)

    def test_nothing_is_proved_where_aws_is_not_a_source_or_cannot_be_reached(self):
        with self.assertRaisesRegex(SystemExit, "aws_method is not set, so AWS is not a source here"):
            self.prove(Clouds(*workspace(self.clock)))
        self.ldo_siem("set", "aws_method", "both")
        with self.assertRaisesRegex(SystemExit, "This machine is not signed in to AWS"):
            self.prove(Clouds(*workspace(self.clock), signed_in=False))
        self.has_cli = False
        with self.assertRaisesRegex(SystemExit, "with the AWS CLI, which is not on this machine"):
            self.prove(Clouds(*workspace(self.clock)))


if __name__ == "__main__":
    unittest.main()
