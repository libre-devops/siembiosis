"""The Splunk app in stacks/04-to-sentinel/splunk-server agrees with itself and with the stack.

Splunk stops taking in every event it has while a ruleset names a destination that does not exist, so
that is checked here and not on somebody's Splunk.
"""

import configparser
import pathlib
import re
import unittest

STACK = pathlib.Path(__file__).resolve().parents[2] / "stacks/04-to-sentinel"
APP = STACK / "splunk-server/siembiosis_events/default"


def conf(name):
    """One of the app's files, with its settings' names as they are written."""
    parser = configparser.ConfigParser(interpolation=None, delimiters=("=",), comment_prefixes=("#",))
    parser.optionxform = str
    parser.read_string((APP / name).read_text(encoding="utf-8"))
    return parser


class SplunkApp(unittest.TestCase):
    def setUp(self):
        self.props, self.transforms, self.outputs = conf("props.conf"), conf("transforms.conf"), conf("outputs.conf")

    def test_every_ruleset_names_a_rule_that_exists(self):
        for sourcetype in self.props.sections():
            rules = [v for k, v in self.props[sourcetype].items() if k.startswith("RULESET-")]
            self.assertEqual(len(rules), 1, f"{sourcetype}: Splunk supports one ruleset for a sourcetype")
            for rule in rules[0].split(","):
                self.assertIn(rule.strip(), self.transforms.sections())

    def test_every_rule_sends_to_destinations_that_exist_and_to_splunk(self):
        for rule in self.transforms.sections():
            named = re.search(r'"([^"]*rfs:[^"]*)"', self.transforms[rule]["INGEST_EVAL"]).group(1).split(",")
            self.assertIn("_splunk_", named, "without it Splunk stops indexing the event")
            for destination in set(named) - {"_splunk_"}:
                self.assertIn(destination, self.outputs.sections())

    def test_the_folder_is_the_one_the_stack_reads(self):
        text = (STACK / "variables.tf").read_text(encoding="utf-8")
        default = re.search(r'variable "splunk_events_folder" \{.*?default\s*=\s*"([^"]+)"', text, re.DOTALL).group(1)
        self.assertEqual(self.outputs["rfs:siembiosis"]["path"], f"file://{default}")

    def test_the_files_are_ones_the_agent_can_read(self):
        settings = self.outputs["rfs:siembiosis"]
        self.assertEqual((settings["format"], settings["compression"], settings["partitionBy"]), ("ndjson", "none", "day"))
        self.assertEqual(settings["format.ndjson.index_time_fields"], "false")

    def test_a_folder_is_made_for_every_month_the_agent_looks_for(self):
        first, end = re.search(r"for year in range\((\d+), (\d+)\)", (STACK / "locals.tf").read_text(encoding="utf-8")).groups()
        years = f"year={{{first}..{int(end) - 1}}}"
        for made in (STACK / "README.md", STACK.parent / "02-splunk/locals.tf"):
            self.assertIn(years, made.read_text(encoding="utf-8"), f"{made}: the agent logs two errors a second for each month without a folder")

    def test_a_full_disk_does_not_stop_splunk(self):
        self.assertEqual(self.outputs["rfs:siembiosis"]["dropEventsOnUploadError"], "true")


if __name__ == "__main__":
    unittest.main()
