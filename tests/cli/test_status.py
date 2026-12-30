#!/usr/bin/env python3
"""Tests for `ldo-siem status`. Azure is played by a function that answers as a healthy estate would,
and each test changes the one answer it is about.

Run: python3 -m unittest discover -s tests/cli
"""

import datetime
import json
import unittest
import urllib.parse

import support
from ldo_siem import certificate, estate, status

NOW = datetime.datetime(2026, 12, 30, 12, 0, tzinfo=datetime.timezone.utc)
GOOD, CLOSE = support.NEWER, support.OLD


def at(**ago):
    """A time before now, as the workspace writes one."""
    return (NOW - datetime.timedelta(**ago)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")


def series(hub, *totals, hours=1):
    return {"metadatavalues": [{"name": {"value": "entityname"}, "value": hub}], "data": [{"timeStamp": at(hours=hours), "total": total} for total in totals]}


def metrics(arrived, read):
    """What Azure Monitor answers for the namespace: messages in and out, for each hub."""
    return {
        "value": [
            {"name": {"value": "IncomingMessages"}, "timeseries": [series(hub, *totals) for hub, totals in arrived.items()]},
            {"name": {"value": "OutgoingMessages"}, "timeseries": [series(hub, *totals) for hub, totals in read.items()]},
        ]
    }


def run(status_, hours):
    return {"properties": {"status": status_, "startTime": at(hours=hours)}}


def logs(**tables):
    """Answers a query by the table it reads."""
    healthy = {
        "AADServicePrincipalSignInLogs": [
            {"Resource": "Microsoft Graph", "LastSignIn": at(minutes=14), "Refused": 0},
            {"Resource": "Azure Event Hubs", "LastSignIn": at(minutes=50), "Refused": 0},
        ],
        "SplunkEvents_CL": [{"Computer": "hf02", "LastArrived": at(minutes=4), "Events": 10}, {"Computer": "hf01", "LastArrived": at(hours=3), "Events": 7}],
        "SplunkAlerts_CL": [{"LastAlert": at(hours=3), "Alerts": 2}],
        "DCRLogErrors": [],
    } | tables

    def answer(command):
        body = json.loads(command[command.index("--body") + 1])
        for table, found in healthy.items():
            if table in body["query"]:
                return support.rows(*found) if found else {"tables": [{"name": "PrimaryResult", "columns": [], "rows": []}]}
        raise AssertionError(f"no table here answers: {body['query'][:80]}")

    return (("rest", "api.loganalytics.io"), answer)


def healthy(*first, **tables):
    """An estate where everything works. Answers given here come before its own."""
    return support.Azure(
        *first,
        logs(**tables),
        (("log-analytics", "workspace", "show"), "22222222-2222-2222-2222-222222222222"),
        (("eventhubs", "eventhub", "list"), ["evh-defender", "evh-sentinel"]),
        (("monitor", "metrics", "list"), metrics({"evh-defender": (5000, 5412), "evh-sentinel": (30,)}, {"EVH-DEFENDER": (10412,), "evh-sentinel": (30,)})),
        (("rest", "/runs"), {"value": [run("Succeeded", 2), run("Succeeded", 5)]}),
        (("ad", "app", "credential", "list"), [certificate.thumbprint(GOOD)]),
        (("ad", "app", "list"), ["11111111-1111-1111-1111-111111111111"]),
    )


class Status(support.Estate):
    def setUp(self):
        super().setUp()
        estate.write_settings("dev", {"splunk_certificate": GOOD})

    def gather(self, azure):
        with unittest.mock.patch.object(estate.subprocess, "run", azure):
            return {about: (state, said) for about, state, said in status.gather("dev", NOW)}

    def test_an_estate_where_everything_works(self):
        found = self.gather(healthy())
        self.assertEqual(
            found,
            {
                "Incidents to Splunk": ("ok", "Splunk signed in to Microsoft Graph 14 minutes ago"),
                "Raw Defender events to Splunk": ("ok", "evh-defender: 10,412 arrived and 10,412 were read in the last 6 hours"),
                "Sentinel tables to Splunk": ("ok", "evh-sentinel: 30 arrived and 30 were read in the last 6 hours"),
                "Splunk alerts to Sentinel": ("ok", "The last alert arrived 3 hours ago, and none of 2 runs in the last day failed"),
                "Splunk events to Sentinel": ("ok", "hf01 sent 3 hours ago; hf02 sent 4 minutes ago"),
                "Incident changes to Sentinel": ("off", "sync_back is not true: Microsoft Sentinel leads, and no change comes back from Splunk"),
                "Rows Azure refused": ("ok", "No rule refused a row in the last day"),
                "Splunk's certificates": ("ok", f"{certificate.thumbprint(GOOD)[:8]} has 366 days left"),
            },
        )

    def test_it_asks_for_what_the_stacks_made(self):
        azure = healthy()
        self.gather(azure)
        asked = {" ".join(command[1:4]): command for command in azure.asked}
        self.assertEqual(azure.argument(asked["monitor log-analytics workspace"], "--workspace-name"), "log-sym-uks-dev-001")
        self.assertEqual(azure.argument(asked["eventhubs eventhub list"], "--namespace-name"), "evhns-sym-uks-dev-bclj-003")
        self.assertTrue(azure.argument(asked["monitor metrics list"], "--resource").endswith("/resourceGroups/rg-sym-uks-dev-003/providers/Microsoft.EventHub/namespaces/evhns-sym-uks-dev-bclj-003"))
        runs = next(command for command in azure.asked if "/runs" in " ".join(command))
        self.assertIn("/workflows/logic-sym-uks-dev-004/runs", azure.argument(runs, "--url"))
        self.assertIn("$filter=startTime ge 2026-12-29T12:00:00Z", runs)
        asks_the_workspace = [command for command in azure.asked if "--url" in command and urllib.parse.urlsplit(azure.argument(command, "--url")).hostname == "api.loganalytics.io"]
        queries = [json.loads(azure.argument(command, "--body"))["query"] for command in asks_the_workspace]
        self.assertTrue(any('SignedInAs =~ "sp-sym-uks-dev-splunk"' in query for query in queries))
        self.assertTrue(any('Rule in~ ("dcr-sym-uks-dev-001", "dcr-sym-uks-dev-004")' in query for query in queries))

    def test_a_hub_nobody_reads_needs_a_look(self):
        found = self.gather(healthy((("monitor", "metrics", "list"), metrics({"evh-defender": (10412,), "evh-sentinel": (30,)}, {"evh-sentinel": (30,)}))))
        self.assertEqual(found["Raw Defender events to Splunk"], ("LOOK", "evh-defender: 10,412 arrived in the last 6 hours and none was read"))
        self.assertEqual(found["Sentinel tables to Splunk"][0], "ok")

    def test_a_hub_nothing_was_ever_sent_to_is_quiet(self):
        found = self.gather(healthy((("monitor", "metrics", "list"), metrics({}, {}))))
        self.assertEqual(found["Raw Defender events to Splunk"], ("quiet", "evh-defender: nothing has arrived in two days"))
        self.assertEqual(found["Sentinel tables to Splunk"], ("quiet", "evh-sentinel: nothing has arrived in two days"))

    def test_a_hub_that_stopped_filling_needs_a_look(self):
        stopped = {
            "value": [
                {"name": {"value": "IncomingMessages"}, "timeseries": [series("evh-defender", 2764, hours=20), series("evh-sentinel", 30)]},
                {"name": {"value": "OutgoingMessages"}, "timeseries": [series("evh-defender", 2764, hours=20), series("evh-sentinel", 30)]},
            ]
        }
        azure = healthy((("monitor", "metrics", "list"), stopped))
        found = self.gather(azure)
        self.assertEqual(found["Raw Defender events to Splunk"], ("LOOK", "evh-defender: nothing has arrived for 6 hours, and 2,764 did in the two days before"))
        self.assertEqual(found["Sentinel tables to Splunk"][0], "ok")
        asked = next(command for command in azure.asked if command[1:4] == ["monitor", "metrics", "list"])
        self.assertEqual((azure.argument(asked, "--offset"), azure.argument(asked, "--interval")), ("2d", "1h"))

    def test_no_hub_for_tables_is_off_and_not_a_fault(self):
        found = self.gather(healthy((("eventhubs", "eventhub", "list"), ["evh-defender"])))
        self.assertEqual(found["Sentinel tables to Splunk"], ("off", "There is no hub evh-sentinel: no table is sent"))

    def test_without_03_to_splunk_both_hubs_are_off(self):
        found = self.gather(healthy((("eventhubs", "eventhub", "list"), support.Refuse("(ResourceGroupNotFound) Resource group 'rg-sym-uks-dev-003' could not be found."))))
        for route in ("Raw Defender events to Splunk", "Sentinel tables to Splunk"):
            self.assertEqual(found[route], ("off", "There is no namespace evhns-sym-uks-dev-bclj-003: 03-to-splunk is not applied"))

    def test_a_direction_switches_off_the_routes_it_leaves_out_and_asks_nothing_about_them(self):
        self.ldo_siem("set", "direction", "push")
        azure = support.Azure((("rest",), support.Refuse("not asked")), (("monitor",), support.Refuse("not asked")))
        lines = {line.split("  ")[0].strip(): line for line in self.ldo_siem("status", azure=azure).splitlines()}
        for route in ("Incidents to Splunk", "Raw Defender events to Splunk", "Sentinel tables to Splunk", "Splunk's certificates"):
            self.assertRegex(lines[route], r"off +direction is push, which leaves this route out")
        self.assertFalse([command for command in azure.asked if "eventhubs" in command or "ad" in command[:2]])
        self.ldo_siem("set", "direction", "pull")
        azure = support.Azure(*((words, support.Refuse("not asked")) for words in (("rest",), ("monitor",), ("eventhubs",), ("ad ",))))
        lines = {line.split("  ")[0].strip(): line for line in self.ldo_siem("status", azure=azure).splitlines()}
        for route in ("Splunk alerts to Sentinel", "Splunk events to Sentinel"):
            self.assertRegex(lines[route], r"off +direction is pull, which leaves this route out")

    def test_without_sign_in_logs_the_incidents_route_is_unknown(self):
        state, said = self.gather(healthy(AADServicePrincipalSignInLogs=[]))["Incidents to Splunk"]
        self.assertEqual(state, "unknown")
        self.assertIn("sign-in logs may not be sent there", said)

    def test_a_refused_sign_in_and_a_stale_one_each_need_a_look(self):
        refused = self.gather(healthy(AADServicePrincipalSignInLogs=[{"Resource": "Microsoft Graph", "LastSignIn": at(minutes=14), "Refused": 3}]))
        self.assertEqual(refused["Incidents to Splunk"], ("LOOK", "Microsoft Entra ID refused 3 sign-ins to Microsoft Graph in the last hour"))
        stale = self.gather(healthy(AADServicePrincipalSignInLogs=[{"Resource": "Microsoft Graph", "LastSignIn": at(hours=31), "Refused": 0}]))
        self.assertEqual(stale["Incidents to Splunk"], ("LOOK", "Splunk last signed in to Microsoft Graph 31 hours ago"))

    def test_a_splunk_that_reads_only_the_hubs_leaves_the_incidents_route_quiet(self):
        found = self.gather(healthy(AADServicePrincipalSignInLogs=[{"Resource": "Azure Event Hubs", "LastSignIn": at(minutes=5), "Refused": 0}]))
        self.assertEqual(found["Incidents to Splunk"], ("quiet", "Splunk has not signed in to Microsoft Graph in two days, though it has to Azure Event Hubs"))

    def test_more_runs_than_azure_lists_at_once_are_not_miscounted(self):
        found = self.gather(healthy((("rest", "/runs"), {"value": [run("Succeeded", 1)] * 250, "nextLink": "https://management.azure.com/next"})))
        self.assertEqual(found["Splunk alerts to Sentinel"], ("ok", "The last alert arrived 3 hours ago, and none of the latest 250 runs in the last day failed"))

    def test_a_server_that_stopped_is_named(self):
        found = self.gather(healthy(SplunkEvents_CL=[{"Computer": "hf01", "LastArrived": at(hours=7), "Events": 3}, {"Computer": "hf02", "LastArrived": at(minutes=1), "Events": 9}]))
        self.assertEqual(found["Splunk events to Sentinel"], ("LOOK", "hf01 last sent 7 hours ago"))

    def test_the_limits_are_the_ones_kept_for_the_alerts(self):
        estate.write_settings("dev", {"splunk_certificate": GOOD, "events_quiet_hours": 2})
        self.assertEqual(self.gather(healthy())["Splunk events to Sentinel"], ("LOOK", "hf01 last sent 3 hours ago"))

    def test_a_route_nobody_has_used_is_quiet(self):
        found = self.gather(healthy(SplunkEvents_CL=[], SplunkAlerts_CL=[{"LastAlert": None, "Alerts": 0}]))
        self.assertEqual(found["Splunk events to Sentinel"], ("quiet", "No event has arrived in two days. `ldo-siem prove events` sends one through"))
        self.assertEqual(found["Splunk alerts to Sentinel"], ("quiet", "No alert has arrived in 30 days. `ldo-siem prove alerts` sends one through"))

    def test_a_run_that_failed_needs_a_look_and_no_logic_app_is_off(self):
        failed = self.gather(healthy((("rest", "/runs"), {"value": [run("Succeeded", 2), run("Failed", 3), run("TimedOut", 4)]})))
        self.assertEqual(failed["Splunk alerts to Sentinel"], ("LOOK", "2 of the Logic App's 3 runs in the last day did not finish: resubmit them from its run history"))
        absent = self.gather(healthy((("rest", "/runs"), support.Refuse("Not Found({\"error\":{\"code\":\"ResourceNotFound\"}})"))))
        self.assertEqual(absent["Splunk alerts to Sentinel"], ("off", "There is no Logic App logic-sym-uks-dev-004: 04-to-sentinel is not applied"))

    def test_the_way_back_is_judged_by_its_own_logic_apps_runs(self):
        about = "Incident changes to Sentinel"
        estate.write_settings("dev", {"splunk_certificate": GOOD, "sync_back": True})
        theirs = ("rest", "-incidents-004/runs")
        azure = healthy((theirs, {"value": [run("Succeeded", 1), run("Cancelled", 2), run("Succeeded", 3)]}))
        self.assertEqual(self.gather(azure)[about], ("ok", "None of 3 runs in the last day failed, and in 1 Sentinel's own change stood"))
        self.assertTrue(any("/workflows/logic-sym-uks-dev-incidents-004/runs" in " ".join(command) for command in azure.asked))
        self.assertEqual(self.gather(healthy((theirs, {"value": [run("Succeeded", 1)]})))[about], ("ok", "None of 1 runs in the last day failed"))
        self.assertEqual(self.gather(healthy((theirs, {"value": []})))[about], ("quiet", "No change has come from Splunk in the last day"))
        failed = self.gather(healthy((theirs, {"value": [run("Failed", 1), run("Cancelled", 2)]})))[about]
        self.assertEqual(failed, ("LOOK", "1 of the Logic App's 2 runs in the last day failed: its run history says why, and Splunk sends a change three times"))
        absent = self.gather(healthy((theirs, support.Refuse("Not Found({\"error\":{\"code\":\"ResourceNotFound\"}})"))))[about]
        self.assertEqual(absent, ("off", "There is no Logic App logic-sym-uks-dev-incidents-004: 04-to-sentinel is not applied with sync_back"))
        # The alerts' own line is not about these runs.
        self.assertEqual(self.gather(healthy((theirs, {"value": [run("Failed", 1)]})))["Splunk alerts to Sentinel"][0], "ok")

    def test_a_row_a_rule_refused_is_shown_with_its_reason(self):
        found = self.gather(healthy(DCRLogErrors=[{"Rule": "dcr-sym-uks-dev-004", "Refused": 12, "Message": "The column  'time'\n is not a number"}]))
        self.assertEqual(found["Rows Azure refused"], ("LOOK", "dcr-sym-uks-dev-004 refused 12: The column 'time' is not a number"))

    def test_a_certificate_close_to_its_last_day_needs_a_look(self):
        estate.write_settings("dev", {"splunk_certificate": GOOD, "splunk_second_certificate": CLOSE})
        azure = healthy((("ad", "app", "credential", "list"), [certificate.thumbprint(GOOD), certificate.thumbprint(CLOSE)]))
        self.assertEqual(
            self.gather(azure)["Splunk's certificates"],
            ("LOOK", f"{certificate.thumbprint(GOOD)[:8]} has 366 days left; {certificate.thumbprint(CLOSE)[:8]} has 5 days left"),
        )

    def test_a_certificate_microsoft_does_not_hold_needs_a_look(self):
        state, said = self.gather(healthy((("ad", "app", "credential", "list"), [])))["Splunk's certificates"]
        self.assertEqual((state, said), ("LOOK", f"{certificate.thumbprint(GOOD)[:8]} has 366 days left, and is not on sp-sym-uks-dev-splunk"))

    def test_no_certificate_kept_is_off(self):
        estate.write_settings("dev", {})
        self.assertEqual(self.gather(healthy())["Splunk's certificates"][0], "off")

    def test_without_the_workspace_what_reads_it_is_off_and_the_rest_still_answers(self):
        found = self.gather(healthy((("log-analytics", "workspace", "show"), support.Refuse("ERROR: (ResourceGroupNotFound) Resource group 'rg-sym-uks-dev-001' could not be found."))))
        for about in ("Incidents to Splunk", "Splunk events to Sentinel", "Rows Azure refused"):
            self.assertEqual(found[about], ("off", "There is no workspace log-sym-uks-dev-001: 01-platform is not applied"))
        self.assertEqual(found["Raw Defender events to Splunk"][0], "ok")
        self.assertEqual(found["Splunk's certificates"][0], "ok")

    def test_a_workspace_that_will_not_answer_is_unknown_and_says_why(self):
        found = self.gather(healthy((("log-analytics", "workspace", "show"), support.Refuse("ERROR: (AuthorizationFailed) The client does not have authorization.\nmore"))))
        for about in ("Incidents to Splunk", "Splunk events to Sentinel", "Rows Azure refused"):
            self.assertEqual(found[about], ("unknown", "(AuthorizationFailed) The client does not have authorization."))

    def test_nobody_signed_in_is_unknown_for_every_line_that_asks_azure(self):
        signed_out = support.Refuse("ERROR: Please run 'az login' to setup account.")
        found = self.gather(support.Azure((("account", "show"), signed_out), ((), signed_out)))
        days = found.pop("Splunk's certificates")
        # Nothing is asked about a way back that is not switched on.
        self.assertEqual(found.pop("Incident changes to Sentinel")[0], "off")
        self.assertEqual(set(found.values()), {("unknown", "Please run 'az login' to setup account.")})
        self.assertEqual(days, ("ok", f"{certificate.thumbprint(GOOD)[:8]} has 366 days left"))

    def test_it_ends_with_1_only_when_something_needs_a_look(self):
        # The command reads the clock, so it is given the one the estate above was written for. With the
        # real one, that estate goes quiet as the day it names goes by.
        gather = status.gather
        clock = unittest.mock.patch.object(status, "gather", lambda workspace, now=None: gather(workspace, now or NOW))
        clock.start()
        self.addCleanup(clock.stop)
        rows = [{"Computer": "hf01", "LastArrived": at(minutes=3), "Events": 1}]
        printed = self.ldo_siem("status", azure=healthy(SplunkEvents_CL=rows, AADServicePrincipalSignInLogs=[]))
        self.assertRegex(printed, r"(?m)^Splunk events to Sentinel      ok       hf01 sent 3 minutes ago$")
        self.assertRegex(printed, r"(?m)^Incidents to Splunk            unknown  No sign-in by")
        self.assertEqual(self.ended, 0)
        self.ldo_siem("status", azure=healthy(DCRLogErrors=[{"Rule": "dcr-sym-uks-dev-001", "Refused": 1, "Message": "no"}]))
        self.assertEqual(self.ended, 1)

    def test_json_is_for_a_program(self):
        listed = json.loads(self.ldo_siem("status", "--json", azure=healthy()))
        self.assertEqual(len(listed), 8)
        self.assertEqual(set(listed[0]), {"route", "state", "found"})


if __name__ == "__main__":
    unittest.main()
