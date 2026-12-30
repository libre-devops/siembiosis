#!/usr/bin/env python3
"""Tests for `ldo-siem prove`. Nothing is posted and nothing waits: the webhook, the workspace and the
clock are all played here.

Run: python3 -m unittest discover -s tests/cli
"""

import datetime
import json
import unittest
import urllib.error

import support
from ldo_siem import estate, prove

MARK = "ldo-siem-proof-20261230t120000z"
ADDRESS = "https://prod-00.uksouth.logic.azure.com:443/workflows/abc/triggers/When_a_Splunk_alert_fires/paths/invoke?sig=secret"
NOW = datetime.datetime(2026, 12, 30, 12, 0, tzinfo=datetime.timezone.utc)


class Clock:
    """Time that passes only when something sleeps."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Webhook:
    """Takes a post, or refuses it, and remembers what it was sent."""

    def __init__(self, code=202):
        self.code, self.posted = code, []

    def __call__(self, request, timeout=None):
        self.posted.append((request.full_url, request.get_method(), json.loads(request.data)))
        if self.code >= 400:
            raise urllib.error.HTTPError(request.full_url, self.code, "refused", {}, None)
        return self

    def __enter__(self):
        return unittest.mock.Mock(status=self.code)

    def __exit__(self, *_):
        return False


def workspace(clock, alert_after=None, incident_after=None, event_after=None, raised_after=None, made_by="Microsoft XDR"):
    """A workspace where each thing turns up once the clock has reached its moment, or never."""

    def answer(command):
        query = json.loads(command[command.index("--body") + 1])["query"]
        assert MARK in query, query
        for table, after, row in (
            ("SplunkAlerts_CL", alert_after, {"TimeGenerated": "2026-12-30T12:00:40Z", "RunId": "0858"}),
            ("SecurityIncident", incident_after, {"IncidentName": "abc", "TimeGenerated": "2026-12-30T12:05:00Z", "IncidentNumber": 42, "Severity": "Informational", "ProviderName": made_by}),
            ("SecurityAlert", raised_after, {"TimeGenerated": "2026-12-30T12:02:00Z", "AlertName": f"Splunk: SIEMbiosis proof {MARK}"}),
            ("SplunkEvents_CL", event_after, {"TimeGenerated": "2026-12-30T12:00:00Z", "Computer": "vm-app-sym-uks-dev-002"}),
        ):
            if f"{table} |" in query:
                return support.rows(row) if after is not None and clock.now >= after else support.rows()
        raise AssertionError(query)

    return (
        (("rest", "api.loganalytics.io"), answer),
        (("log-analytics", "workspace", "show"), "22222222-2222-2222-2222-222222222222"),
        (("rest", "listCallbackUrl"), ADDRESS),
    )


class Proving(support.Estate):
    def setUp(self):
        super().setUp()
        self.clock, self.webhook = Clock(), Webhook()
        for patch in (
            unittest.mock.patch.object(prove.time, "monotonic", self.clock.monotonic),
            unittest.mock.patch.object(prove.time, "sleep", self.clock.sleep),
            unittest.mock.patch.object(prove, "mark", lambda: MARK),
            unittest.mock.patch.object(prove.urllib.request, "urlopen", self.webhook),
        ):
            patch.start()
            self.addCleanup(patch.stop)


class Alerts(Proving):
    def test_an_alert_goes_from_here_to_an_incident(self):
        azure = support.Azure(*workspace(self.clock, alert_after=45, incident_after=330))
        printed = self.ldo_siem("prove", "alerts", azure=azure).splitlines()
        ((address, method, body),) = self.webhook.posted
        self.assertEqual((address, method), (ADDRESS, "POST"))
        self.assertEqual((body["search_name"], body["sid"], body["result"]["severity"]), (f"SIEMbiosis proof {MARK}", MARK, "informational"))
        self.assertEqual(
            printed,
            [
                f"Posted the alert {MARK}.",
                "Waiting up to 15 minutes for it in SplunkAlerts_CL.",
                "It is in SplunkAlerts_CL after 45 seconds.",
                "Microsoft Sentinel raised an incident for it after 5 minutes 30 seconds.",
                "Incident 42 is the proof. Close it in Microsoft Sentinel.",
            ],
        )
        self.assertEqual(self.ended, 0)
        self.assertNotIn("sig=secret", "\n".join(printed) + self.said)

    def test_what_it_sends_is_what_the_rule_makes_an_informational_incident_of(self):
        body = prove.alert(MARK)
        self.assertEqual(set(body), {"sid", "search_name", "app", "owner", "results_link", "result"})
        rule = (support.REPOSITORY / "stacks/04-to-sentinel/queries/splunk-alert.kql.tftpl").read_text(encoding="utf-8")
        self.assertIn('Urgency in ("info", "informational"), "Informational"', rule)
        self.assertIn("tostring(Result.severity)", rule)

    def test_a_machine_the_webhook_does_not_let_call_is_told_what_to_do(self):
        self.webhook.code = 401
        azure = support.Azure(*workspace(self.clock))
        with self.assertRaises(SystemExit) as refused:
            self.ldo_siem("prove", "alerts", azure=azure)
        said = str(refused.exception)
        self.assertIn("refused this machine (HTTP 401)", said)
        self.assertIn("--from test-server", said)
        self.assertNotIn("sig=secret", said)

    def test_the_test_server_posts_it_where_this_machine_may_not(self):
        answers = ((("vm", "run-command", "invoke"), "Enable succeeded: \n[stdout]\n202\n[stderr]\n"), *workspace(self.clock, alert_after=0, incident_after=0))
        azure = support.Azure(*answers)
        self.ldo_siem("prove", "alerts", "--from", "test-server", azure=azure)
        sent = next(command for command in azure.asked if "run-command" in command)
        script = azure.argument(sent, "--scripts")
        self.assertEqual(azure.argument(sent, "--name"), "vm-app-sym-uks-dev-002")
        self.assertTrue(script.startswith("curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"))
        self.assertTrue(script.endswith(f"' '{ADDRESS}'"))
        self.assertIn(MARK, script)
        self.assertEqual((self.webhook.posted, self.ended), ([], 0))

    def test_a_post_the_webhook_did_not_take_stops_it(self):
        azure = support.Azure((("vm", "run-command", "invoke"), "Enable succeeded: \n[stdout]\n401\n[stderr]\n"), *workspace(self.clock))
        with self.assertRaisesRegex(SystemExit, "the webhook did not take it: HTTP 401"):
            self.ldo_siem("prove", "alerts", "--from", "test-server", azure=azure)

    def test_a_server_that_could_not_post_says_what_curl_said(self):
        said = "Enable succeeded: \n[stdout]\n000\n[stderr]\ncurl: (6) Could not resolve host\n"
        azure = support.Azure((("vm", "run-command", "invoke"), said), *workspace(self.clock))
        with self.assertRaisesRegex(SystemExit, r"HTTP 000\. curl: \(6\) Could not resolve host$"):
            self.ldo_siem("prove", "alerts", "--from", "test-server", azure=azure)

    def test_by_hand_it_prints_the_post_without_the_address_and_waits(self):
        azure = support.Azure(*workspace(self.clock, alert_after=30, incident_after=60))
        printed = self.ldo_siem("prove", "alerts", "--from", "hand", azure=azure)
        self.assertIn("' 'ADDRESS'", printed)
        self.assertIn(MARK, printed)
        self.assertFalse(any("listCallbackUrl" in " ".join(command) for command in azure.asked))
        self.assertEqual((self.webhook.posted, self.ended), ([], 0))

    def test_an_incident_has_the_whole_wait_to_itself_once_the_alert_is_written(self):
        # A new workspace: ten minutes for its first row, and the incident eight minutes after that.
        azure = support.Azure(*workspace(self.clock, alert_after=600, incident_after=1080))
        printed = self.ldo_siem("prove", "alerts", azure=azure)
        self.assertIn("Microsoft Sentinel raised an incident for it after 18 minutes", printed)
        self.assertEqual(self.ended, 0)

    def test_an_alert_that_never_arrives_ends_with_1_when_the_time_is_up(self):
        azure = support.Azure(*workspace(self.clock))
        printed = self.ldo_siem("prove", "alerts", "--wait", "2", azure=azure)
        self.assertEqual(self.ended, 1)
        self.assertLessEqual(self.clock.now, 120)
        self.assertIn("Waiting up to 2 minutes", printed)
        self.assertIn("It has not arrived. `ldo-siem status`", self.said)

    def test_an_alert_the_rule_did_nothing_with_ends_with_1(self):
        azure = support.Azure(*workspace(self.clock, alert_after=30))
        self.ldo_siem("prove", "alerts", "--wait", "3", azure=azure)
        self.assertEqual(self.ended, 1)
        self.assertIn("the rule Splunk alert in Microsoft Sentinel has raised nothing for it yet", self.said)

    def test_an_alert_the_rule_raised_with_no_incident_yet_says_which(self):
        azure = support.Azure(*workspace(self.clock, alert_after=30, raised_after=60))
        self.ldo_siem("prove", "alerts", "--wait", "3", azure=azure)
        self.assertEqual(self.ended, 1)
        self.assertIn(f"The rule raised an alert for it, and no incident is in SecurityIncident yet. Look for {MARK} among the incidents.", self.said)

    def test_the_workspace_is_asked_in_a_way_that_survives_a_missing_table(self):
        for query in (prove.INCIDENT, prove.RAISED):
            self.assertTrue(query.startswith("union isfuzzy=true\n    (datatable ("))


class Events(Proving):
    def test_an_event_cannot_be_sent_from_here_and_azure_is_not_asked(self):
        azure = support.Azure()
        with self.assertRaisesRegex(SystemExit, "cannot be sent from here"):
            self.ldo_siem("prove", "events", "--from", "here", azure=azure)
        self.assertEqual(azure.asked, [])

    def test_without_the_workspace_nothing_is_sent(self):
        gone = support.Refuse("ERROR: (ResourceGroupNotFound) Resource group 'rg-sym-uks-dev-001' could not be found.")
        azure = support.Azure((("log-analytics", "workspace", "show"), gone))
        with self.assertRaisesRegex(SystemExit, "^There is no workspace log-sym-uks-dev-001: 01-platform is not applied$"):
            self.ldo_siem("prove", "alerts", azure=azure)
        self.assertEqual(self.webhook.posted, [])

    def test_the_line_is_one_splunk_would_write_in_the_folder_the_rule_reads(self):
        line = prove.event(MARK, "hf01", NOW)
        self.assertEqual(line, {"time": 1798632000.0, "host": "hf01", "source": "ldo-siem", "sourcetype": "siembiosis:proof", "event": MARK})
        sample = json.loads((support.REPOSITORY / "tests/samples/splunk-events.ndjson").read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(set(line), set(sample))
        month, file = prove.event_file("/var/siembiosis/events/", MARK, NOW)
        self.assertEqual(month, "/var/siembiosis/events/year=2026/month=12")
        self.assertEqual(file, f"/var/siembiosis/events/year=2026/month=12/day=30/{MARK}.ndjson")

    def test_the_test_server_writes_it_and_the_table_has_it(self):
        answers = ((("vm", "run-command", "invoke"), "Enable succeeded: \n[stdout]\nwritten\n[stderr]\n"), *workspace(self.clock, event_after=90))
        azure = support.Azure(*answers)
        printed = self.ldo_siem("prove", "events", "--from", "test-server", azure=azure).splitlines()
        script = azure.argument(next(command for command in azure.asked if "run-command" in command), "--scripts").splitlines()
        self.assertEqual(script[0], "set -eu")
        self.assertRegex(script[1], r"^install -d -m 0750 '/var/siembiosis/events/year=\d{4}/month=\d\d/day=\d\d'$")
        self.assertRegex(script[2], rf"^printf '%s\\n' '\{{.*\"event\": \"{MARK}\".*\}}' > '/var/siembiosis/events/year=\d{{4}}/month=\d\d/day=\d\d/{MARK}\.ndjson'$")
        self.assertRegex(script[3], r"^chown -R --reference='/var/siembiosis/events/year=\d{4}/month=\d\d' '/var/siembiosis/events/year=\d{4}/month=\d\d/day=\d\d'$")
        self.assertEqual(
            printed,
            [
                f"Wrote the event {MARK} on vm-app-sym-uks-dev-002.",
                "Waiting up to 15 minutes for it in SplunkEvents_CL.",
                "It is in SplunkEvents_CL after 90 seconds.",
                "vm-app-sym-uks-dev-002 sent it. Nothing is left to tidy up: the server clears the file out itself.",
            ],
        )
        self.assertEqual(self.ended, 0)

    def test_the_folder_is_the_one_kept_for_04_to_sentinel(self):
        estate.write_settings("dev", {"splunk_events_folder": "/data/splunk/out"})
        printed = self.ldo_siem("prove", "events", azure=support.Azure(*workspace(self.clock, event_after=0)))
        self.assertIn("Run this on the Splunk server", printed)
        self.assertRegex(printed, rf"> '/data/splunk/out/year=\d{{4}}/month=\d\d/day=\d\d/{MARK}\.ndjson'")
        self.assertEqual(self.ended, 0)

    def test_an_event_that_never_arrives_ends_with_1(self):
        self.ldo_siem("prove", "events", "--from", "hand", "--wait", "1", azure=support.Azure(*workspace(self.clock)))
        self.assertEqual(self.ended, 1)
        self.assertIn("see whether Azure Monitor Agent or Vector is running", self.said)


class All(Proving):
    """An event and an alert out, and the incident back in Splunk by both add-ons."""

    def setUp(self):
        super().setUp()
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "sentinel_tables", '["SecurityIncident", "SecurityAlert"]')

    def azure(self, found, made_by="Microsoft XDR"):
        def server(command):
            script = command[command.index("--scripts") + 1]
            said = "202" if script.startswith("curl -sS -o /dev/null") else found if "search/jobs/export" in script else "written"
            return f"Enable succeeded: \n[stdout]\n{said}\n[stderr]\n"

        return support.Azure((("vm", "run-command", "invoke"), server), *workspace(self.clock, alert_after=0, incident_after=0, event_after=0, made_by=made_by))

    def searches(self, azure):
        return [script for script in (azure.argument(command, "--scripts") for command in azure.asked if "run-command" in command) if "search/jobs/export" in script]

    def test_a_mark_that_goes_all_the_way_round_is_found_in_splunk_by_both_routes(self):
        azure = self.azure("ms365:defender:incident,1\nms365:defender:incident:alerts,1\nmscs:azure:eventhub,2")
        printed = self.ldo_siem("prove", "all", azure=azure).splitlines()
        self.assertEqual(
            printed[-4:],
            [
                "Waiting up to 15 minutes for the incident in Splunk.",
                "Splunk has it from Microsoft Graph, as ms365:defender:incident.",
                "Splunk has it from Sentinel's hub, as mscs:azure:eventhub.",
                "Every route a mark can travel carried it. Raw Defender events are Defender's to send: `ldo-siem status` says whether they arrive.",
            ],
        )
        self.assertEqual(self.ended, 0)
        search = next(script for script in (azure.argument(command, "--scripts") for command in azure.asked if "run-command" in command) if "search/jobs/export" in script)
        self.assertIn(f'search=search index=main earliest=-4h "{MARK}" | stats count by sourcetype', search)
        self.assertIn("give_up=$(( $(date +%s) + 900 ))", search)
        # Splunk's password reaches curl in a file, never as an argument.
        self.assertIn('-K "$config"', search)
        self.assertNotIn("-u ", search)

    def test_an_incident_one_add_on_did_not_bring_ends_with_1_and_says_which(self):
        self.ldo_siem("prove", "all", azure=self.azure("ms365:defender:incident,1"))
        self.assertEqual(self.ended, 1)
        self.assertIn("Splunk does not have it from Sentinel's hub", self.said)

    def test_a_workspace_that_is_not_in_the_defender_portal_is_said_at_once_and_graph_is_not_waited_for(self):
        azure = self.azure("mscs:azure:eventhub,1", made_by="Azure Sentinel")
        printed = self.ldo_siem("prove", "all", azure=azure)
        self.assertEqual(self.ended, 1)
        self.assertIn("this workspace is not connected to the Defender portal, and Microsoft Graph does not hold its incidents", self.said)
        self.assertIn("Splunk has it from Sentinel's hub", printed)
        (search,) = self.searches(azure)
        self.assertIn("grep -q '^mscs:azure:eventhub,'", search)
        self.assertNotIn("grep -q '^ms365:defender:incident,'", search)

    def test_with_neither_place_to_have_it_from_splunk_is_not_asked(self):
        self.ldo_siem("set", "sentinel_tables", '["AuditLogs"]')
        azure = self.azure("", made_by="Azure Sentinel")
        printed = self.ldo_siem("prove", "all", azure=azure)
        self.assertEqual(self.ended, 1)
        self.assertEqual(self.searches(azure), [])
        self.assertNotIn("for the incident in Splunk", printed)

    def test_an_incident_defender_made_and_splunk_lacks_points_at_the_sign_in(self):
        self.ldo_siem("prove", "all", azure=self.azure("mscs:azure:eventhub,1"))
        self.assertEqual(self.ended, 1)
        self.assertIn("Splunk does not have it from Microsoft Graph, where Defender put it", self.said)

    def test_where_incidents_are_not_sent_to_the_hub_it_is_not_looked_for_there(self):
        self.ldo_siem("set", "sentinel_tables", '["AuditLogs"]')
        azure = self.azure("ms365:defender:incident,1")
        printed = self.ldo_siem("prove", "all", azure=azure)
        self.assertIn("SecurityIncident is not among sentinel_tables", printed)
        self.assertEqual(self.ended, 0)
        search = next(script for script in (azure.argument(command, "--scripts") for command in azure.asked if "run-command" in command) if "search/jobs/export" in script)
        self.assertNotIn("grep -q '^mscs:azure:eventhub'", search)

    def test_it_needs_the_test_server_and_both_directions(self):
        with self.assertRaisesRegex(SystemExit, "needs the server 02-splunk builds"):
            self.ldo_siem("prove", "all", "--from", "hand", azure=self.azure(""))
        self.ldo_siem("set", "direction", "push")
        with self.assertRaisesRegex(SystemExit, "needs both directions and test_server_enabled"):
            self.ldo_siem("prove", "all", azure=self.azure(""))


class Sync(Proving):
    """An incident raised and then changed in Microsoft Sentinel, and each state found in Splunk's lookup."""

    ME = {"id": "11111111-1111-1111-1111-111111111111", "names": ["Analyst@Example.org", None]}

    def setUp(self):
        super().setUp()
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "sentinel_tables", '["SecurityIncident"]')

    def azure(self, new="New||Informational|", closed="Closed|BenignPositive|Low|analyst@example.org", me=ME):
        def server(command):
            script = command[command.index("--scripts") + 1]
            return f"Enable succeeded: \n[stdout]\n{new if '^New|' in script else closed}\n[stderr]\n"

        return support.Azure(
            (("vm", "run-command", "invoke"), server),
            (("rest", "--method put", "Microsoft.SecurityInsights/incidents/"), {"etag": '"first"', "properties": {"incidentNumber": 42}}),
            (("ad", "signed-in-user", "show"), me),
            *workspace(self.clock),
        )

    def puts(self, azure):
        return [json.loads(azure.argument(command, "--body")) for command in azure.asked if "put" in command]

    def test_splunk_is_found_to_follow_sentinel_through_a_close_a_severity_and_an_owner(self):
        azure = self.azure()
        printed = self.ldo_siem("prove", "sync", azure=azure).splitlines()
        self.assertEqual(self.ended, 0)
        self.assertEqual(printed[0], "Raised incident 42 in Microsoft Sentinel, as New and Informational.")
        self.assertIn("Splunk holds it as New, Informational after 0 seconds.", printed)
        self.assertIn("Closed it in Microsoft Sentinel as a benign positive, made it Low, and gave it to you.", printed)
        self.assertIn("Splunk holds it as Closed, BenignPositive, Low after 0 seconds.", printed)
        # Whoever is signed in is never named: an address in a terminal is an address in a log.
        self.assertEqual(printed[-2], "Its owner in Splunk is you.")
        self.assertNotIn("example.org", "\n".join(printed).lower())
        first, second = self.puts(azure)
        self.assertEqual((first["properties"]["status"], first["properties"]["severity"]), ("New", "Informational"))
        self.assertIn(MARK, first["properties"]["title"])
        self.assertEqual(
            {name: second["properties"][name] for name in ("status", "classification", "classificationReason", "severity", "owner")},
            {"status": "Closed", "classification": "BenignPositive", "classificationReason": "SuspiciousButExpected", "severity": "Low", "owner": {"objectId": self.ME["id"]}},
        )
        # Both go to one incident, and the second says which state it changes.
        addresses = {azure.argument(command, "--url") for command in azure.asked if "put" in command}
        self.assertEqual(len(addresses), 1)
        self.assertIn("/resourceGroups/rg-sym-uks-dev-001/providers/Microsoft.OperationalInsights/workspaces/log-sym-uks-dev-001/", addresses.pop())
        self.assertEqual(second["etag"], '"first"')

    def test_the_lookup_is_asked_for_the_mark_and_for_each_state_in_turn(self):
        azure = self.azure()
        self.ldo_siem("prove", "sync", azure=azure)
        new, closed = (azure.argument(command, "--scripts") for command in azure.asked if "run-command" in command)
        self.assertIn(f'| inputlookup siembiosis_incidents where title="*{MARK}*"', new)
        self.assertIn("grep -q -- '^New||Informational|$'", new)
        self.assertIn("grep -q -- '^Closed|BenignPositive|Low|..*$'", closed)
        self.assertIn('-K "$config"', closed)

    def test_a_lookup_that_never_holds_it_ends_with_1_before_anything_is_changed(self):
        azure = self.azure(new="")
        self.ldo_siem("prove", "sync", azure=azure)
        self.assertEqual(self.ended, 1)
        self.assertIn("Splunk's lookup siembiosis_incidents does not hold it", self.said)
        self.assertEqual(len(self.puts(azure)), 1)

    def test_a_lookup_that_stays_behind_says_what_it_holds(self):
        self.ldo_siem("prove", "sync", azure=self.azure(closed="New||Informational|"))
        self.assertEqual(self.ended, 1)
        self.assertIn("Splunk's lookup holds it as New, nothing, Informational, nothing, which is not what Microsoft Sentinel says", self.said)

    def test_an_owner_who_is_somebody_else_ends_with_1(self):
        self.ldo_siem("prove", "sync", azure=self.azure(closed="Closed|BenignPositive|Low|other@example.org"))
        self.assertEqual(self.ended, 1)
        self.assertIn("an owner for it who is not you", self.said)

    def test_with_nobody_signed_in_as_a_person_no_owner_is_given_or_looked_for(self):
        azure = self.azure(closed="Closed|BenignPositive|Low|", me=support.Refuse("signed in as a service principal"))
        printed = self.ldo_siem("prove", "sync", azure=azure)
        self.assertEqual(self.ended, 0)
        self.assertNotIn("owner", self.puts(azure)[1]["properties"])
        self.assertNotIn("Its owner", printed)
        closed = [azure.argument(command, "--scripts") for command in azure.asked if "run-command" in command][1]
        self.assertIn("grep -q -- '^Closed|BenignPositive|Low|$'", closed)

    def test_it_needs_the_test_server_the_route_in_and_the_table(self):
        with self.assertRaisesRegex(SystemExit, "needs the server 02-splunk builds"):
            self.ldo_siem("prove", "sync", "--from", "hand", azure=self.azure())
        self.ldo_siem("set", "sentinel_tables", '["AuditLogs"]')
        with self.assertRaisesRegex(SystemExit, "SecurityIncident, which is not among sentinel_tables"):
            self.ldo_siem("prove", "sync", azure=self.azure())
        self.ldo_siem("set", "direction", "push")
        with self.assertRaisesRegex(SystemExit, "needs 03-to-splunk and test_server_enabled"):
            self.ldo_siem("prove", "sync", azure=self.azure())
        # A pull alone is enough: Sentinel leads, and nothing has to go back.
        self.ldo_siem("set", "direction", "pull")
        self.ldo_siem("set", "sentinel_tables", '["SecurityIncident"]')
        self.ldo_siem("prove", "sync", azure=self.azure())
        self.assertEqual(self.ended, 0)


class Back(Proving):
    """The way back: a change asked for in Splunk and found in Microsoft Sentinel, and Sentinel's own change standing."""

    ASKED = "The change. It is sent within five minutes, and shows in siembiosis_incidents once the incident's own SIEM has made it."

    def setUp(self):
        super().setUp()
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "sentinel_tables", '["SecurityIncident"]')
        self.ldo_siem("set", "sync_back", "true")
        # The incident as Sentinel has it, and what Splunk did with each change it was asked for.
        self.incident, self.puts = {"etag": '"0"', "properties": {"incidentNumber": 42}}, 0
        self.asked = []

    def azure(self, makes=True, ends="overtaken", keeps=True):
        def put(command):
            self.puts += 1
            self.incident = {"etag": f'"{self.puts}"', "properties": {"incidentNumber": 42, **json.loads(command[command.index("--body") + 1])["properties"]}}
            return self.incident

        def server(command):
            script = command[command.index("--scripts") + 1]
            if "siembiosis_incidents_change" in script:
                self.asked.append(script)
                # The Logic App makes the first change. The second it cancels, since Sentinel has moved on.
                if makes and len(self.asked) == 1:
                    self.incident["properties"].update(status="Active", severity="Medium", classification=None)
                said = self.ASKED if keeps else "Nothing: the incident is like this already."
            elif "siembiosis_incident_changes" in script:
                said = ends
            else:
                properties = self.incident["properties"]
                said = "|".join((properties["status"], properties.get("classification") or "", properties["severity"], ""))
            return f"Enable succeeded: \n[stdout]\n{said}\n[stderr]\n"

        return support.Azure(
            (("vm", "run-command", "invoke"), server),
            (("rest", "--method put", "Microsoft.SecurityInsights/incidents/"), put),
            (("rest", "--method get", "Microsoft.SecurityInsights/incidents/"), lambda _: self.incident),
            (("ad", "signed-in-user", "show"), support.Refuse("signed in as a service principal")),
            *workspace(self.clock),
        )

    def test_a_change_made_in_splunk_is_found_in_sentinel_and_sentinels_own_stands(self):
        azure = self.azure()
        printed = self.ldo_siem("prove", "sync", azure=azure).splitlines()
        self.assertEqual(self.ended, 0)
        self.assertIn("Splunk follows Microsoft Sentinel: status, closing reason, severity and owner. sync_back is on, so now the way back.", printed)
        self.assertIn("Microsoft Sentinel says Active and Medium after 0 seconds. Waiting for Splunk's lookup to hear it back.", printed)
        self.assertIn("Splunk dropped its change as overtaken after 0 seconds, and Microsoft Sentinel still says Active and High.", printed)
        self.assertTrue(printed[-1].startswith("Both ways: a change made in Splunk is made in Microsoft Sentinel, and Sentinel's own change stands"))
        first, second = self.asked
        self.assertIn(f'| inputlookup siembiosis_incidents where title="*{MARK}*" | eval status="Active", severity="Medium" | `siembiosis_incidents_change`', first)
        self.assertIn('eval status="Closed", classification="FalsePositive", classification_reason="InaccurateData" | `siembiosis_incidents_change`', second)
        # Sentinel is changed before Splunk is asked the second time, and the incident is left closed.
        puts = [json.loads(azure.argument(command, "--body")) for command in azure.asked if "put" in command]
        self.assertEqual([put["properties"]["severity"] for put in puts], ["Informational", "Low", "High", "High"])
        self.assertEqual((puts[-1]["properties"]["status"], puts[-1]["properties"]["classification"]), ("Closed", "BenignPositive"))
        order = [" ".join(command) for command in azure.asked]
        high = next(index for index, command in enumerate(order) if "put" in command and '"severity": "High"' in command)
        self.assertLess(high, next(index for index, command in enumerate(order) if "FalsePositive" in command))
        # A change in Sentinel is written with the etag just read, and with everything else as it was.
        self.assertEqual((puts[2]["etag"], puts[2]["properties"]["status"], puts[2]["properties"]["title"]), ('"2"', "Active", puts[0]["properties"]["title"]))

    def test_a_change_splunk_would_not_keep_stops_it(self):
        self.ldo_siem("prove", "sync", azure=self.azure(keeps=False))
        self.assertEqual(self.ended, 1)
        self.assertIn("Splunk did not keep the change: Nothing: the incident is like this already.", self.said)
        self.assertEqual(len(self.asked), 1)

    def test_a_change_that_never_reaches_sentinel_says_where_to_look(self):
        self.ldo_siem("prove", "sync", azure=self.azure(makes=False))
        self.assertEqual(self.ended, 1)
        self.assertIn("Microsoft Sentinel does not say so.", self.said)
        self.assertIn("the run history of logic-sym-uks-dev-incidents-004", self.said)
        self.assertEqual(len(self.asked), 1)

    def test_a_second_change_that_was_made_after_all_is_not_passed_off_as_the_rule_working(self):
        for ends in ("done", "sent", ""):
            self.asked = []
            self.ldo_siem("prove", "sync", azure=self.azure(ends=ends))
            self.assertEqual(self.ended, 1)
            self.assertIn(f"Splunk's change ended as {ends or 'nothing'}, and Microsoft Sentinel says Active and High.", self.said)

    def test_the_wait_for_the_change_ends_once_it_has_ended(self):
        azure = self.azure()
        self.ldo_siem("prove", "sync", azure=azure)
        (script,) = [azure.argument(command, "--scripts") for command in azure.asked if "run-command" in command and "siembiosis_incident_changes" in azure.argument(command, "--scripts")]
        self.assertIn(f'| inputlookup siembiosis_incident_changes where title="*{MARK}*" | sort 0 - asked | head 1 | table state', script)
        self.assertIn("if case \"$found\" in waiting|sent|'') false;; esac; then break; fi", script)


if __name__ == "__main__":
    unittest.main()
