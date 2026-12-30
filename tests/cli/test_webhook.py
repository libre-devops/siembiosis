#!/usr/bin/env python3
"""Tests for `ldo-siem webhook`: the address Splunk posts to, and making a new one.

Run: python3 -m unittest discover -s tests/cli
"""

import json
import unittest

import support

OLD = "https://prod-00.uksouth.logic.azure.com:443/workflows/abc/triggers/When_a_Splunk_alert_fires/paths/invoke?api-version=2016-10-01&sig=old"
NEW = OLD.replace("sig=old", "sig=new")


class LogicApp:
    """A Logic App whose address changes when its key does, unless it is told not to."""

    def __init__(self, changes=True):
        self.address, self.changes, self.keys = OLD, changes, []

    def answers(self):
        return ((("rest", "listCallbackUrl"), lambda _: self.address), (("rest", "regenerateAccessKey"), self.regenerate))

    def regenerate(self, command):
        self.keys.append(json.loads(command[command.index("--body") + 1]))
        if self.changes:
            self.address = NEW
        return ""


class Webhook(support.Estate):
    def test_show_prints_the_address_and_nothing_else(self):
        azure = support.Azure(*LogicApp().answers())
        self.assertEqual(self.ldo_siem("webhook", "show", azure=azure), OLD + "\n")
        (asked,) = azure.asked
        self.assertEqual(
            azure.argument(asked, "--url"),
            "/subscriptions/{subscriptionId}/resourceGroups/rg-sym-uks-dev-004/providers/Microsoft.Logic/workflows/logic-sym-uks-dev-004"
            "/triggers/When_a_Splunk_alert_fires/listCallbackUrl?api-version=2019-05-01",
        )
        self.assertEqual(self.said, "")

    def test_rotate_makes_a_new_key_and_prints_the_new_address(self):
        app = LogicApp()
        azure = support.Azure(*app.answers())
        self.assertEqual(self.ldo_siem("webhook", "rotate", azure=azure), NEW + "\n")
        self.assertEqual(app.keys, [{"keyType": "Primary"}])
        self.assertIn("/workflows/logic-sym-uks-dev-004/regenerateAccessKey?api-version=2019-05-01", azure.argument(azure.asked[1], "--url"))
        self.assertIn("The one before it is refused from now on", self.said)
        self.assertNotIn("sig=", self.said)
        self.assertEqual(azure.applied, [])

    def test_an_address_that_did_not_change_is_reported(self):
        with self.assertRaisesRegex(SystemExit, "the address has not changed"):
            self.ldo_siem("webhook", "rotate", azure=support.Azure(*LogicApp(changes=False).answers()))

    def test_a_logic_app_that_is_not_there_says_so(self):
        gone = support.Refuse('ERROR: Not Found({"error":{"code":"ResourceGroupNotFound","message":"Resource group could not be found."}})')
        with self.assertRaisesRegex(SystemExit, "^There is no Logic App logic-sym-uks-dev-004: 04-to-sentinel is not applied$"):
            self.ldo_siem("webhook", "show", azure=support.Azure((("rest", "listCallbackUrl"), gone)))

    def test_a_refusal_for_another_reason_is_said_as_azure_said_it(self):
        with self.assertRaisesRegex(SystemExit, "AuthorizationFailed"):
            self.ldo_siem("webhook", "rotate", azure=support.Azure((("rest", "listCallbackUrl"), support.Refuse("(AuthorizationFailed) No."))))


if __name__ == "__main__":
    unittest.main()
