#!/usr/bin/env python3
"""Tests for `ldo-siem plan`, `apply` and `destroy`. PowerShell is played by a function, so nothing is applied.

Run: python3 -m unittest discover -s tests/cli
"""

import unittest

import support
from ldo_siem import certificate

OLD, NEW, NEWER = support.OLD, support.NEW, support.NEWER

FOLDERS = ("01-platform", "02-splunk", "03-to-splunk", "04-to-sentinel", "05-observability", "06-splunk-addons")


def azure(server=NEW, applies=0):
    """An Azure with a test server that holds a certificate."""
    return support.Azure((("vm", "run-command", "invoke"), f"Enable succeeded: \n[stdout]\n{server}\n[stderr]\n"), applies=applies)


class Stacks(support.Estate):
    def setUp(self):
        super().setUp()
        for folder in FOLDERS:
            (self.folder / "stacks" / folder).mkdir(parents=True)
            (self.folder / "stacks" / folder / "main.tf").write_text("")
        (self.folder / "stacks" / "07-not-built").mkdir()

    def test_the_stacks_are_listed_in_the_order_an_apply_takes_them(self):
        listed = self.ldo_siem("stacks").splitlines()
        self.assertEqual(listed[0], "01-platform  (ldo-siem apply platform)")
        self.assertEqual(listed[-1], "06-splunk-addons  (ldo-siem apply splunk-addons)")
        self.assertEqual(len(listed), len(FOLDERS))

    def test_a_stack_is_named_with_its_number_or_without(self):
        played = azure()
        self.ldo_siem("plan", "to-splunk", azure=played)
        self.ldo_siem("apply", "06-splunk-addons", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("plan", "03-to-splunk"), ("apply", "06-splunk-addons")])

    def test_a_stack_that_is_not_there_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "There is no stack splunk-web"):
            self.ldo_siem("apply", "splunk-web")

    def test_every_stack_is_applied_in_one_run_where_there_is_no_test_server(self):
        played = azure()
        self.ldo_siem("apply", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("apply", "all")])
        self.assertEqual(played.asked, [])

    def test_with_a_test_server_its_certificate_is_kept_before_the_stacks_that_use_it(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        played = azure(server=NEW)
        printed = self.ldo_siem("apply", "all", azure=played)
        self.assertEqual(
            [(operation, stack) for operation, stack, _ in played.applied],
            [("apply", "01-platform,02-splunk"), ("apply", "03-to-splunk,04-to-sentinel,05-observability,06-splunk-addons")],
        )
        # The stacks after the server are given the certificate. The ones before it were not.
        self.assertNotIn("splunk_certificate", played.applied[0][2])
        self.assertEqual(played.applied[1][2]["splunk_certificate"], NEW)
        self.assertEqual(self.kept()["splunk_certificate"], NEW)
        self.assertIn(f"Kept as splunk_certificate: {certificate.thumbprint(NEW)}", printed)

    def test_a_server_that_is_built_again_has_its_new_certificate_kept_beside_the_old_one(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "splunk_certificate", OLD)
        played = azure(server=NEW)
        self.ldo_siem("apply", azure=played)
        self.assertEqual(self.kept()["splunk_certificate"], OLD)
        self.assertEqual(self.kept()["splunk_second_certificate"], NEW)
        self.assertEqual(played.applied[1][2]["splunk_second_certificate"], NEW)

    def test_a_certificate_that_is_kept_already_is_left_as_it_is(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "splunk_certificate", NEW)
        printed = self.ldo_siem("apply", azure=azure(server=NEW))
        self.assertIn("already kept, as splunk_certificate", printed)
        self.assertNotIn("splunk_second_certificate", self.kept())

    def test_a_third_certificate_stops_the_apply_before_anything_uses_it(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "splunk_certificate", OLD)
        self.ldo_siem("set", "splunk_second_certificate", NEW)
        played = azure(server=NEWER)
        with self.assertRaisesRegex(SystemExit, "Two certificates are kept already"):
            self.ldo_siem("apply", azure=played)
        self.assertEqual([stack for _, stack, _ in played.applied], ["01-platform,02-splunk"])

    def test_a_server_that_did_not_build_stops_the_apply_there(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        played = azure(applies=1)
        self.ldo_siem("apply", azure=played)
        self.assertEqual(self.ended, 1)
        self.assertEqual([stack for _, stack, _ in played.applied], ["01-platform,02-splunk"])
        self.assertEqual(played.asked, [])

    def test_pull_leaves_out_what_goes_to_sentinel(self):
        self.ldo_siem("set", "direction", "pull")
        played = azure()
        self.ldo_siem("apply", azure=played)
        self.ldo_siem("plan", "all", azure=played)
        took = "01-platform,02-splunk,03-to-splunk,05-observability,06-splunk-addons"
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("apply", took), ("plan", took)])
        self.assertEqual(played.applied[0][2]["direction"], "pull")

    def test_push_leaves_out_what_goes_to_splunk_and_its_add_ons(self):
        self.ldo_siem("set", "direction", "push")
        played = azure()
        self.ldo_siem("apply", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("apply", "01-platform,02-splunk,04-to-sentinel,05-observability")])

    def test_push_asks_the_test_server_for_no_certificate(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "direction", "push")
        played = azure(server=NEW)
        self.ldo_siem("apply", "all", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("apply", "01-platform,02-splunk,04-to-sentinel,05-observability")])
        self.assertEqual(played.asked, [])
        self.assertNotIn("splunk_certificate", self.kept())

    def test_pull_with_a_test_server_keeps_its_certificate_for_the_stacks_it_takes(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "direction", "pull")
        played = azure(server=NEW)
        self.ldo_siem("apply", "all", azure=played)
        self.assertEqual(
            [(operation, stack) for operation, stack, _ in played.applied],
            [("apply", "01-platform,02-splunk"), ("apply", "03-to-splunk,05-observability,06-splunk-addons")],
        )
        self.assertEqual(played.applied[1][2]["splunk_certificate"], NEW)

    def test_a_stack_the_direction_leaves_out_is_not_applied_by_name(self):
        self.ldo_siem("set", "direction", "pull")
        played = azure()
        with self.assertRaisesRegex(SystemExit, "direction is pull, which leaves 04-to-sentinel out.*set direction both.*destroy to-sentinel"):
            self.ldo_siem("apply", "to-sentinel", azure=played)
        with self.assertRaisesRegex(SystemExit, "direction is pull, which leaves 04-to-sentinel out"):
            self.ldo_siem("plan", "04-to-sentinel", azure=played)
        self.assertEqual(played.applied, [])

    def test_a_stack_built_under_another_direction_can_still_be_destroyed(self):
        self.ldo_siem("set", "direction", "push")
        played = azure()
        self.ldo_siem("destroy", "to-splunk", azure=played)
        self.ldo_siem("destroy", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("destroy", "03-to-splunk"), ("destroy", "all")])

    def test_the_list_says_which_stacks_the_direction_leaves_out(self):
        self.ldo_siem("set", "direction", "push")
        listed = self.ldo_siem("stacks").splitlines()
        self.assertEqual(listed[2], "03-to-splunk  (left out: direction is push)")
        self.assertEqual(listed[3], "04-to-sentinel  (ldo-siem apply to-sentinel)")
        self.assertEqual(listed[5], "06-splunk-addons  (left out: direction is push)")

    def test_a_direction_that_is_not_one_of_the_three_is_refused(self):
        self.ldo_siem("set", "direction", "sync")
        with self.assertRaisesRegex(SystemExit, "direction is sync. It has to be both, pull, push"):
            self.ldo_siem("apply", azure=azure())

    def test_one_stack_and_a_destroy_are_run_as_they_always_were(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        played = azure()
        self.ldo_siem("apply", "splunk", azure=played)
        self.ldo_siem("plan", azure=played)
        self.ldo_siem("destroy", "all", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("apply", "02-splunk"), ("plan", "all"), ("destroy", "all")])
        self.assertEqual(played.asked, [])


if __name__ == "__main__":
    unittest.main()
