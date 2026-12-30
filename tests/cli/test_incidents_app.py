#!/usr/bin/env python3
"""Tests for the Splunk app that keeps incidents in step. Splunk is not run: the app's files are read as
Splunk reads them, and checked against each other.

Run: python3 -m unittest discover -s tests/cli
"""

import json
import re
import unittest

from ldo_siem import estate, server

APP = estate.STACKS.joinpath(*server.INCIDENTS_APP)
FOLLOW = ("SIEMbiosis: keep incidents in step", "SIEMbiosis: read every incident again")


def conf(name):
    """A .conf file as stanzas of settings. A line that ends with a backslash carries on to the next."""
    stanzas, stanza = {}, None
    for line in re.sub(r"\\\n", "", APP.joinpath("default", f"{name}.conf").read_text(encoding="utf-8")).splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if line.startswith("["):
            stanza = stanzas.setdefault(line.strip()[1:-1], {})
        else:
            key, _, value = line.partition("=")
            stanza[key.strip()] = value.strip()
    return stanzas


class App(unittest.TestCase):
    def setUp(self):
        self.searches, self.macros = conf("savedsearches"), conf("macros")
        self.fields = [field.strip() for field in conf("transforms")["siembiosis_incidents"]["fields_list"].split(",")]

    def test_every_macro_a_search_uses_is_defined(self):
        for name, search in self.searches.items():
            used = re.findall(r"`([^`]+)`", search["search"])
            self.assertTrue(used, name)
            self.assertEqual([macro for macro in used if macro not in self.macros], [], name)

    def test_the_lookup_names_each_field_the_collection_keeps(self):
        kept = [key.removeprefix("field.") for key in conf("collections")["siembiosis_incidents"] if key.startswith("field.")]
        self.assertEqual(self.fields, ["_key", *kept])

    def test_the_state_a_search_writes_is_the_lookups_fields_and_nothing_else(self):
        written = self.macros["siembiosis_incidents_state"]["definition"].rsplit("| table ", 1)[1].split()
        self.assertEqual(written, self.fields)

    def test_what_is_kept_in_step_is_status_closing_reason_severity_and_owner(self):
        for field in ("status", "classification", "classification_reason", "severity", "owner"):
            self.assertIn(field, self.fields)
        self.assertFalse([field for field in self.fields if "comment" in field])

    def test_every_search_that_follows_writes_only_what_is_newer_and_by_key(self):
        for name in FOLLOW:
            self.assertRegex(self.searches[name]["search"], r"`siembiosis_incidents_newer` \| outputlookup append=true key_field=_key siembiosis_incidents$", name)
        self.assertIn("where isnull(kept) OR modified > kept", self.macros["siembiosis_incidents_newer"]["definition"])

    def test_one_search_runs_on_a_timer_and_reads_a_day_and_the_other_is_run_by_hand(self):
        timed, by_hand = self.searches["SIEMbiosis: keep incidents in step"], self.searches["SIEMbiosis: read every incident again"]
        self.assertEqual((timed["enableSched"], timed["cron_schedule"]), ("1", "*/5 * * * *"))
        self.assertIn("_index_earliest=-24h", timed["search"])
        self.assertEqual(by_hand["enableSched"], "0")
        self.assertNotIn("_index_earliest", by_hand["search"])

    def test_the_source_the_cli_writes_for_another_index_is_the_apps_own_with_the_index_changed(self):
        ours = self.macros["siembiosis_incidents_source"]["definition"]
        theirs = server.INCIDENTS_SOURCE.format(index="main").splitlines()
        self.assertEqual(theirs, ["[siembiosis_incidents_source]", f"definition = {ours}"])


class Changes(unittest.TestCase):
    """What the app does with a change somebody asks for in Splunk, which is sent only where both ways is switched on."""

    def setUp(self):
        self.searches, self.macros = conf("savedsearches"), conf("macros")
        self.fields = [field.strip() for field in conf("transforms")["siembiosis_incident_changes"]["fields_list"].split(",")]
        self.sends = self.searches[server.SENDS]
        self.trigger = json.loads(estate.STACKS.joinpath("04-to-sentinel", "workflows", "splunk-incident-change.json").read_text())["triggers"]["When_Splunk_changes_an_incident"]

    def test_the_lookup_names_each_field_the_collection_keeps(self):
        kept = [key.removeprefix("field.") for key in conf("collections")["siembiosis_incident_changes"] if key.startswith("field.")]
        self.assertEqual(self.fields, ["_key", *kept])

    def test_a_change_is_kept_with_every_field_and_under_a_key_of_splunks_own(self):
        asked = self.macros["siembiosis_incidents_change"]["definition"]
        written = re.search(r"appendpipe \[where state=\"waiting\" \| table (.+?) \| outputlookup append=true siembiosis_incident_changes \| where false\(\)\]", asked)
        self.assertEqual(written.group(1).split(), self.fields[1:])
        # The lookup of incidents is read and never written: it says what the incident's own SIEM says.
        self.assertNotRegex(asked, r"outputlookup[^|\]]* siembiosis_incidents\b")

    def test_what_is_due_is_worked_out_and_written_back_under_the_same_keys(self):
        due = self.macros["siembiosis_incident_changes_due"]["definition"]
        self.assertEqual(due.rsplit("| table ", 1)[1].split(), self.fields)
        self.assertIn('case(asked_at < newest, "replaced", says=wants, "done", says!=saw, "overtaken", now() - sent_at < 1200, state, tries >= 3, "gave up", true(), "sending")', due)
        self.assertRegex(self.sends["search"], r"^\| `siembiosis_incident_changes_due` \| outputlookup append=true key_field=_key siembiosis_incident_changes \| where state=\"sent\" AND sent=strftime\(now\(\), ")

    def test_both_ways_is_not_the_default(self):
        self.assertEqual((self.sends["enableSched"], self.sends["action.webhook.param.url"]), ("0", ""))

    def test_each_change_is_a_call_of_its_own(self):
        for setting, wanted in (("alert.digest_mode", "0"), ("counttype", "number of events"), ("relation", "greater than"), ("quantity", "0"), ("actions", "webhook"), ("alert.suppress", "0")):
            self.assertEqual(self.sends[setting], wanted, setting)

    def test_what_is_sent_is_what_the_logic_app_takes(self):
        sent = self.sends["search"].rsplit("| table ", 1)[1].split()
        takes = self.trigger["inputs"]["schema"]["properties"]["result"]
        self.assertEqual(sorted(name for name in sent if name != "number"), sorted(takes["properties"]))
        self.assertEqual([name for name in takes["required"] if name not in sent], [])
        # The values the macro lets through are the ones the trigger takes, so a change is refused in
        # Splunk, where somebody is looking, and not in Azure.
        asked = self.macros["siembiosis_incidents_change"]["definition"]
        for field, values in (("status", "status"), ("severity", "severity"), ("classification", "classification"), ("classification_reason", "classification_reason")):
            allowed = re.search(rf"NOT in\({field}, ([^)]+)\)", asked).group(1).replace('"', "").split(", ")
            self.assertEqual(sorted(value for value in takes["properties"][values]["enum"] if value or field == "classification_reason"), sorted(allowed), field)

    def test_nothing_can_travel_in_a_loop(self):
        # A search that reads what Microsoft sent writes the lookup of incidents and nothing else, and
        # the search that sends reads the changes somebody asked for and never the index.
        for name in FOLLOW:
            self.assertNotIn("siembiosis_incident_changes", self.searches[name]["search"])
        self.assertNotIn("siembiosis_incident_changes", self.macros["siembiosis_incidents_state"]["definition"] + self.macros["siembiosis_incidents_newer"]["definition"])
        self.assertNotIn("siembiosis_incidents_source", self.sends["search"] + self.macros["siembiosis_incident_changes_due"]["definition"])
        self.assertNotIn("index=", self.macros["siembiosis_incident_changes_due"]["definition"])


if __name__ == "__main__":
    unittest.main()
