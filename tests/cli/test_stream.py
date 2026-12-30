#!/usr/bin/env python3
"""Tests for `ldo-siem stream`. Defender is played by a function, so nothing is signed in to.

Run: python3 -m unittest discover -s tests/cli
"""

import json
import types
import unittest

import support
from ldo_siem import stream

GROUP = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-example/providers"
NAMESPACE = f"{GROUP}/Microsoft.EventHub/namespaces/evhns-example"
ACCOUNT = f"{GROUP}/Microsoft.Storage/storageAccounts/saexample"


class Defender:
    """Keeps settings the way the service does, and records every body it is sent."""

    def __init__(self, refuse=None, forget=False):
        self.settings, self.bodies, self.refuse, self.forget = {}, [], refuse, forget

    def __call__(self, command, **_):
        if command[1:3] == ["account", "show"]:
            return types.SimpleNamespace(returncode=0, stdout=support.SUBSCRIPTION, stderr="")
        method, address = (command[command.index(option) + 1] for option in ("--method", "--url"))
        if command[command.index("--resource") + 1] != stream.AUDIENCE:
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


class Streams(support.Estate):
    def run_script(self, defender, *arguments):
        return self.ldo_siem("stream", *arguments, azure=defender)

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

    def test_a_namespace_of_your_own_needs_its_hub(self):
        defender = Defender()
        with self.assertRaisesRegex(SystemExit, "--event-hub is needed"):
            self.run_script(defender, "set", "--event-hub-namespace-id", NAMESPACE)
        self.assertEqual(defender.bodies, [])

    def test_with_nothing_said_it_streams_to_the_hub_03_to_splunk_made(self):
        defender = Defender()
        printed = self.run_script(defender, "set")
        (body,) = defender.bodies
        self.assertEqual(body["id"], "siembiosis")
        self.assertEqual(
            body["eventHubProperties"],
            {
                "eventHubResourceId": f"/subscriptions/{support.SUBSCRIPTION}/resourceGroups/rg-sym-uks-dev-003/providers/Microsoft.EventHub/namespaces/evhns-sym-uks-dev-bclj-003",
                "subscriptionId": support.SUBSCRIPTION,
                "resourceGroup": "rg-sym-uks-dev-003",
                "namespace": "evhns-sym-uks-dev-bclj-003",
                "name": "evh-defender",
            },
        )
        self.assertIn("siembiosis: event hub evh-defender in evhns-sym-uks-dev-bclj-003, 10 tables", printed)
        self.assertIn("streams nothing", self.run_script(defender, "remove"))


if __name__ == "__main__":
    unittest.main()
