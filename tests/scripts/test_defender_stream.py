#!/usr/bin/env python3
"""Tests for scripts/defender_stream.py. The Azure CLI is played by a function, so nothing is signed in to.

Run: python3 -m unittest discover -s tests/scripts
"""

import io
import json
import pathlib
import sys
import types
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout

REPOSITORY = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPOSITORY / "scripts"))

import defender_stream  # noqa: E402  (the path is set on the line above)

GROUP = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-example/providers"
NAMESPACE = f"{GROUP}/Microsoft.EventHub/namespaces/evhns-example"
ACCOUNT = f"{GROUP}/Microsoft.Storage/storageAccounts/saexample"


class Defender:
    """Keeps settings the way the service does, and records every body it is sent."""

    def __init__(self, refuse=None, forget=False):
        self.settings, self.bodies, self.refuse, self.forget = {}, [], refuse, forget

    def __call__(self, command, **_):
        method, address = (command[command.index(option) + 1] for option in ("--method", "--url"))
        if command[command.index("--resource") + 1] != defender_stream.AUDIENCE:
            raise AssertionError("the token has to be for Defender")
        if self.refuse == method:
            return types.SimpleNamespace(returncode=1, stdout="", stderr="Forbidden")
        answer = ""
        if method == "post":
            body = json.loads(command[command.index("--body") + 1])
            self.bodies.append(body)
            if not self.forget:
                self.settings[body["id"]] = body
        elif method == "delete" and not self.forget:
            del self.settings[address.rpartition("/")[2]]
        elif method == "get":
            answer = json.dumps({"value": list(self.settings.values())})
        return types.SimpleNamespace(returncode=0, stdout=answer, stderr="")


class Streams(unittest.TestCase):
    def run_script(self, defender, *arguments):
        with unittest.mock.patch.object(defender_stream.subprocess, "run", defender), redirect_stdout(io.StringIO()) as printed:
            defender_stream.main(list(arguments))
        return printed.getvalue()

    def test_a_tenant_with_no_stream(self):
        self.assertIn("streams nothing", self.run_script(Defender(), "show"))

    def test_an_event_hub_takes_every_device_table(self):
        defender = Defender()
        printed = self.run_script(defender, "set", "--name", "siembiosis", "--event-hub-namespace-id", NAMESPACE, "--event-hub", "defender")
        (body,) = defender.bodies
        self.assertEqual(
            body["eventHubProperties"],
            {
                "eventHubResourceId": NAMESPACE,
                "subscriptionId": "00000000-0000-0000-0000-000000000000",
                "resourceGroup": "rg-example",
                "namespace": "evhns-example",
                "name": "defender",
            },
        )
        self.assertIsNone(body["storageAccountProperties"])
        self.assertEqual(len(body["logs"]), 10)
        self.assertIn({"category": "AdvancedHunting-DeviceProcessEvents", "enabled": True}, body["logs"])
        self.assertIn("siembiosis: event hub defender in evhns-example, 10 tables: DeviceEvents,", printed)
        self.assertNotIn("0000-0000", printed)

    def test_a_storage_account_takes_the_tables_named(self):
        defender = Defender()
        printed = self.run_script(defender, "set", "--name", "siembiosis", "--storage-account-id", ACCOUNT, "--tables", "DeviceInfo")
        (body,) = defender.bodies
        self.assertEqual(body["storageAccountProperties"]["storageAccountResourceId"], ACCOUNT)
        self.assertIsNone(body["eventHubProperties"])
        self.assertEqual(printed.strip(), "siembiosis: storage account saexample, 1 tables: DeviceInfo")

    def test_a_stream_is_removed(self):
        defender = Defender()
        self.run_script(defender, "set", "--name", "siembiosis", "--storage-account-id", ACCOUNT)
        self.assertIn("streams nothing", self.run_script(defender, "remove", "--name", "siembiosis"))

    def test_a_refusal_stops_it(self):
        with self.assertRaisesRegex(SystemExit, "refused the post: Forbidden"):
            self.run_script(Defender(refuse="post"), "set", "--name", "siembiosis", "--storage-account-id", ACCOUNT)

    def test_a_change_that_did_not_take_is_reported(self):
        defender = Defender()
        self.run_script(defender, "set", "--name", "siembiosis", "--storage-account-id", ACCOUNT)
        defender.forget = True
        with self.assertRaisesRegex(SystemExit, "still in its list"):
            self.run_script(defender, "remove", "--name", "siembiosis")
        with self.assertRaisesRegex(SystemExit, "not in its list"):
            self.run_script(defender, "set", "--name", "other", "--storage-account-id", ACCOUNT)

    def test_the_wrong_kind_of_resource_is_refused(self):
        for resource_id in (ACCOUNT, f"{NAMESPACE}/eventhubs/defender", "evhns-example"):
            with self.subTest(resource_id), self.assertRaisesRegex(SystemExit, "not the resource id"):
                self.run_script(Defender(), "set", "--name", "siembiosis", "--event-hub-namespace-id", resource_id, "--event-hub", "defender")

    def test_a_namespace_needs_its_hub(self):
        with redirect_stderr(io.StringIO()) as printed, self.assertRaises(SystemExit):
            defender_stream.main(["set", "--name", "siembiosis", "--event-hub-namespace-id", NAMESPACE])
        self.assertIn("--event-hub is needed", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
