#!/usr/bin/env python3
"""Tests for `ldo-siem hub read`: what it makes of messages, with no hub to read.

Run: python3 -m unittest discover -s tests/cli
"""

import datetime
import json
import unittest

import support
from ldo_siem import hub


def process(command, happened="2026-12-25T10:00:00.1234567Z"):
    return {
        "time": "2026-12-25T10:01:00Z",
        "tenantId": "00000000-0000-0000-0000-000000000000",
        "category": "AdvancedHunting-DeviceProcessEvents",
        "properties": {"Timestamp": happened, "ProcessCommandLine": command, "ProcessId": 7, "AdditionalFields": None},
    }


class Reading(unittest.TestCase):
    def test_a_message_holds_many_records(self):
        tally = hub.Tally()
        tally.add(json.dumps({"records": [process("ls"), process("id")]}))
        tally.add(json.dumps({"records": [{"category": "AdvancedHunting-DeviceInfo", "properties": {}}]}))
        self.assertEqual(tally.report().splitlines(), ["2 messages, 3 records", "  DeviceProcessEvents: 2", "  DeviceInfo: 1"])

    def test_a_message_can_be_one_record(self):
        self.assertEqual(hub.records('{"Type": "SigninLogs"}'), [{"Type": "SigninLogs"}])

    def test_marked_events_are_counted_and_timed(self):
        tally = hub.Tally("siembiosis-1234")
        enqueued = datetime.datetime(2026, 12, 25, 10, 5, tzinfo=datetime.timezone.utc)
        tally.add(json.dumps({"records": [process("true siembiosis-1234"), process("ls")]}), enqueued)
        self.assertIn("1 records hold 'siembiosis-1234'\n  DeviceProcessEvents: 1", tally.report())
        self.assertIn("from the event to the hub: 300 to 300 seconds", tally.report())

    def test_a_shape_gives_nothing_away(self):
        tally = hub.Tally()
        tally.add(json.dumps({"records": [process("secret")]}))
        self.assertEqual(
            tally.shapes["DeviceProcessEvents"],
            {
                "time": "str",
                "tenantId": "str",
                "category": "str",
                "properties": {"Timestamp": "str", "ProcessCommandLine": "str", "ProcessId": "int", "AdditionalFields": "null"},
            },
        )
        self.assertNotIn("secret", json.dumps(tally.shapes))


class Asked(support.Estate):
    def test_the_packages_it_needs_are_named_when_they_are_missing(self):
        with unittest.mock.patch.dict("sys.modules", {"azure.eventhub": None}), self.assertRaisesRegex(SystemExit, "pip install azure-eventhub azure-identity"):
            self.ldo_siem("hub", "read")

    def test_half_an_app_registration_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "--tenant, --client and --certificate go together"):
            self.ldo_siem("hub", "read", "--tenant", "00000000-0000-0000-0000-000000000000")


if __name__ == "__main__":
    unittest.main()
