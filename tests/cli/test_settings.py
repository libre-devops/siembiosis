#!/usr/bin/env python3
"""Tests for the settings ldo-siem keeps, and for plan, apply and destroy, which run with them.

Run: python3 -m unittest discover -s tests/cli
"""

import contextlib
import io
import unittest
import unittest.mock

import support
from ldo_siem import estate, settings, terraform


class Kept(support.Estate):
    """What set, unset and settings do to the file."""

    def test_nothing_is_kept_at_first(self):
        self.assertIn("Nothing is kept for dev yet", self.ldo_siem("settings"))
        self.assertFalse((self.folder / "dev.tfvars.json").exists())

    def test_a_list_is_kept_as_a_list_and_text_as_text(self):
        self.assertIn("03-to-splunk", self.ldo_siem("set", "sentinel_tables", '["AuditLogs", "SigninLogs"]'))
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "events_quiet_hours", "12")
        self.ldo_siem("set", "short", "acme")
        self.assertEqual(self.kept(), {"events_quiet_hours": 12, "sentinel_tables": ["AuditLogs", "SigninLogs"], "short": "acme", "test_server_enabled": True})

    def test_a_file_is_kept_whole(self):
        note = self.folder / "owner.txt"
        note.write_text("the soc\n", encoding="utf-8")
        self.ldo_siem("set", "owner", "--file", str(note))
        self.assertEqual(self.kept(), {"owner": "the soc\n"})

    def test_a_name_no_stack_takes_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "No stack has a variable called sentinel_table"):
            self.ldo_siem("set", "sentinel_table", "[]")
        self.assertFalse((self.folder / "dev.tfvars.json").exists())

    def test_settings_says_where_each_goes_and_keeps_it_short(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "splunk_certificate", "-----BEGIN CERTIFICATE-----\n" + "A" * 2000)
        shown = self.ldo_siem("settings").splitlines()
        self.assertEqual(shown[1], "test_server_enabled (03, 04, 06): true")
        self.assertRegex(shown[0], r"^splunk_certificate \(03, 05\): -----BEGIN CERTIFICATE----- A+\.\.\. \(2,028 characters\)$")

    def test_a_setting_is_taken_away(self):
        self.ldo_siem("set", "short", "acme")
        self.ldo_siem("set", "loc", "euw")
        self.assertIn("no longer kept", self.ldo_siem("unset", "short"))
        self.assertEqual(self.kept(), {"loc": "euw"})
        with self.assertRaisesRegex(SystemExit, "short is not kept for dev"):
            self.ldo_siem("unset", "short")

    def test_each_environment_has_a_file_of_its_own(self):
        self.ldo_siem("set", "short", "acme")
        self.ldo_siem("set", "short", "beta", "--workspace", "tst")
        self.assertEqual((estate.setting("dev", "short"), estate.setting("tst", "short")), ("acme", "beta"))
        with self.assertRaisesRegex(SystemExit, "not the name of a workspace"):
            self.ldo_siem("settings", "--workspace", "../dev")

    def test_a_file_that_is_not_settings_is_refused(self):
        (self.folder / "dev.tfvars.json").write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "has to hold one object"):
            self.ldo_siem("settings")
        (self.folder / "dev.tfvars.json").write_text("{", encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "is not JSON"):
            self.ldo_siem("settings")

    def test_git_ignores_the_settings(self):
        self.assertIn("*.tfvars.json", (support.REPOSITORY / ".gitignore").read_text(encoding="utf-8").splitlines())


class Handed(support.Estate):
    """What Terraform is given when a stack is planned or applied."""

    def test_each_setting_goes_as_terraform_reads_one(self):
        self.ldo_siem("set", "sentinel_tables", '["AuditLogs", "SigninLogs"]')
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "short", "acme")
        passed, kept, overridden = settings.environment("dev", {"PATH": "/usr/bin"})
        self.assertEqual(
            passed,
            {"PATH": "/usr/bin", "TF_VAR_sentinel_tables": '["AuditLogs","SigninLogs"]', "TF_VAR_short": "acme", "TF_VAR_test_server_enabled": "true"},
        )
        self.assertEqual((kept, overridden), (["sentinel_tables", "short", "test_server_enabled"], []))

    def test_the_environment_wins_and_is_named(self):
        self.ldo_siem("set", "short", "acme")
        self.ldo_siem("set", "loc", "euw")
        estate.os.environ["TF_VAR_short"] = "beta"
        azure = support.Azure()
        self.ldo_siem("plan", "platform", azure=azure)
        self.assertEqual(azure.applied, [("plan", "01-platform", {"short": "beta", "loc": "euw"})])
        self.assertEqual(self.said, "Settings from dev.tfvars.json: loc.\nSet in the environment, so not taken from dev.tfvars.json: short.\n")

    def test_an_apply_runs_with_what_is_kept_and_ends_as_it_ends(self):
        self.ldo_siem("set", "sentinel_tables", '["AuditLogs"]')
        azure = support.Azure(applies=3)
        self.ldo_siem("apply", "03-to-splunk", azure=azure)
        self.assertEqual(azure.applied, [("apply", "03-to-splunk", {"sentinel_tables": '["AuditLogs"]'})])
        self.assertEqual(self.ended, 3)

    def test_every_stack_is_the_default_and_a_destroy_is_a_destroy(self):
        azure = support.Azure()
        self.ldo_siem("destroy", azure=azure)
        self.assertEqual((azure.applied, self.ended, self.said), ([("destroy", "01-platform,02-splunk,03-to-splunk,04-to-sentinel,05-observability,06-splunk-addons", {})], 0, ""))

    def test_a_stack_that_is_not_there_is_refused_before_anything_runs(self):
        azure = support.Azure()
        with self.assertRaisesRegex(SystemExit, "There is no stack to-splnk. The stacks are: 01-platform, .*05-observability"):
            self.ldo_siem("apply", "to-splnk", azure=azure)
        self.assertEqual(azure.applied, [])

    def test_the_stacks_are_listed_in_order(self):
        listed = self.ldo_siem("stacks").splitlines()
        self.assertEqual(listed[0], "01-platform  (ldo-siem apply platform)")
        self.assertEqual([line.split()[0] for line in listed], terraform.built())

    def test_a_command_of_your_own_runs_with_them(self):
        self.ldo_siem("set", "short", "acme")
        ran = []

        def command(arguments, env, check):
            ran.append((arguments, env.get("TF_VAR_short")))
            return support.types.SimpleNamespace(returncode=0)

        self.ldo_siem("run", "--", "terraform", "plan", "-out", "tfplan", azure=command)
        self.assertEqual(ran, [(["terraform", "plan", "-out", "tfplan"], "acme")])

    def test_what_was_said_first_is_out_before_the_command_starts(self):
        order = []

        class Printed(io.StringIO):
            def flush(self):
                order.append("out")
                super().flush()

        def command(arguments, env, check):
            order.append("ran")
            return support.types.SimpleNamespace(returncode=0)

        with unittest.mock.patch.object(estate.subprocess, "run", command), contextlib.redirect_stdout(Printed()), contextlib.redirect_stderr(io.StringIO()):
            settings.run_with("dev", ["terraform", "plan"])
        self.assertEqual(order[:2], ["out", "ran"])


class Named(support.Estate):
    """The names the commands look for are the names the stacks give: each stack's tests pin the same ones."""

    def test_the_names_are_the_stacks_own(self):
        names = estate.Names("default")
        self.assertEqual(
            (names.platform_group, names.workspace_name, names.alerts_rule),
            ("rg-sym-uks-default-001", "log-sym-uks-default-001", "dcr-sym-uks-default-001"),
        )
        self.assertEqual((names.server_group, names.server), ("rg-sym-uks-default-002", "vm-app-sym-uks-default-002"))
        self.assertEqual((names.to_splunk_group, names.app), ("rg-sym-uks-default-003", "sp-sym-uks-default-splunk"))
        self.assertEqual(names.namespace(support.SUBSCRIPTION), "evhns-sym-uks-default-bclj-003")
        self.assertEqual(
            (names.to_sentinel_group, names.logic_app, names.events_rule),
            ("rg-sym-uks-default-004", "logic-sym-uks-default-004", "dcr-sym-uks-default-004"),
        )
        self.assertEqual(names.observability_group, "rg-sym-uks-default-005")

    def test_names_follow_the_settings_and_then_the_environment(self):
        self.ldo_siem("set", "short", "acme")
        self.assertEqual(estate.Names("dev").workspace_name, "log-acme-uks-dev-001")
        estate.os.environ["TF_VAR_loc"] = "euw"
        self.assertEqual(estate.Names("dev").workspace_name, "log-acme-euw-dev-001")


if __name__ == "__main__":
    unittest.main()
