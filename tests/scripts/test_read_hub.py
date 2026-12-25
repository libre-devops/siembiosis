#!/usr/bin/env python3
"""Tests for scripts/read_hub.py: what it makes of messages, with no hub to read.

Run: python3 -m unittest discover -s tests/scripts
"""

import datetime
import json
import pathlib
import sys
import unittest

REPOSITORY = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPOSITORY / "scripts"))

import read_hub  # noqa: E402  (the path is set on the line above)


def process(command, happened="2026-12-25T10:00:00.1234567Z"):
    return {
        "time": "2026-12-25T10:01:00Z",
        "tenantId": "00000000-0000-0000-0000-000000000000",
        "category": "AdvancedHunting-DeviceProcessEvents",
        "properties": {"Timestamp": happened, "ProcessCommandLine": command, "ProcessId": 7, "AdditionalFields": None},
    }


class Reading(unittest.TestCase):
    def test_a_message_holds_many_records(self):
        tally = read_hub.Tally()
        tally.add(json.dumps({"records": [process("ls"), process("id")]}))
        tally.add(json.dumps({"records": [{"category": "AdvancedHunting-DeviceInfo", "properties": {}}]}))
        self.assertEqual(tally.report().splitlines(), ["2 messages, 3 records", "  DeviceProcessEvents: 2", "  DeviceInfo: 1"])

    def test_a_message_can_be_one_record(self):
        self.assertEqual(read_hub.records('{"Type": "SigninLogs"}'), [{"Type": "SigninLogs"}])

    def test_marked_events_are_counted_and_timed(self):
        tally = read_hub.Tally("siembiosis-1234")
        enqueued = datetime.datetime(2026, 12, 25, 10, 5, tzinfo=datetime.timezone.utc)
        tally.add(json.dumps({"records": [process("true siembiosis-1234"), process("ls")]}), enqueued)
        self.assertIn("1 records hold 'siembiosis-1234'\n  DeviceProcessEvents: 1", tally.report())
        self.assertIn("from the event to the hub: 300 to 300 seconds", tally.report())

    def test_a_shape_gives_nothing_away(self):
        tally = read_hub.Tally()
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


if __name__ == "__main__":
    unittest.main()
