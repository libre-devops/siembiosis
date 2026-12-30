#!/usr/bin/env python3
"""Tests for the Splunk app that keeps incidents in step. Splunk is not run: the app's files are read as
Splunk reads them, and checked against each other.

Run: python3 -m unittest discover -s tests/cli
"""

import re
import unittest

from ldo_siem import estate, server

APP = estate.STACKS.joinpath(*server.INCIDENTS_APP)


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

    def test_every_search_writes_only_what_is_newer_and_by_key(self):
        for name, search in self.searches.items():
            self.assertRegex(search["search"], r"`siembiosis_incidents_newer` \| outputlookup append=true key_field=_key siembiosis_incidents$", name)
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


if __name__ == "__main__":
    unittest.main()
