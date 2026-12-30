#!/usr/bin/env python3
"""Tests for scripts/settings.py and what scripts/estate.py keeps for it. The settings go to a temporary
folder, and no command is really run.

Run: python3 -m unittest discover -s tests/scripts
"""

import io
import json
import pathlib
import sys
import tempfile
import types
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout

REPOSITORY = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPOSITORY / "scripts"))

import estate  # noqa: E402  (the path is set on the line above)
import settings  # noqa: E402


class Folder(unittest.TestCase):
    """Each test has a folder of its own in place of the repository's top, and an empty environment."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        for patch in (
            unittest.mock.patch.object(estate, "REPOSITORY", self.folder),
            unittest.mock.patch.dict(settings.os.environ, {}, clear=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def run_script(self, *arguments):
        with redirect_stdout(io.StringIO()) as printed:
            settings.main(["--workspace", "dev", *arguments])
        return printed.getvalue()

    def kept(self):
        return json.loads((self.folder / "dev.tfvars.json").read_text(encoding="utf-8"))


class Kept(Folder):
    """What set, unset and show do to the file."""

    def test_nothing_is_kept_at_first(self):
        self.assertIn("Nothing is kept for dev yet", self.run_script("show"))
        self.assertFalse((self.folder / "dev.tfvars.json").exists())

    def test_a_list_is_kept_as_a_list_and_text_as_text(self):
        printed = self.run_script("set", "sentinel_tables", '["AuditLogs", "SigninLogs"]')
        self.assertIn("03-to-splunk", printed)
        self.run_script("set", "test_server_enabled", "true")
        self.run_script("set", "events_quiet_hours", "12")
        self.run_script("set", "short", "acme")
        self.assertEqual(self.kept(), {"events_quiet_hours": 12, "sentinel_tables": ["AuditLogs", "SigninLogs"], "short": "acme", "test_server_enabled": True})

    def test_a_file_is_kept_whole(self):
        certificate = self.folder / "splunk.crt.pem"
        certificate.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
        printed = self.run_script("set", "splunk_certificate", "--file", str(certificate))
        self.assertIn("03-to-splunk, 05-observability", printed)
        self.assertEqual(self.kept()["splunk_certificate"], certificate.read_text(encoding="utf-8"))

    def test_a_name_no_stack_takes_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "No stack has a variable called sentinel_table"):
            self.run_script("set", "sentinel_table", "[]")
        self.assertFalse((self.folder / "dev.tfvars.json").exists())

    def test_show_says_where_each_setting_goes_and_keeps_it_short(self):
        self.run_script("set", "test_server_enabled", "true")
        self.run_script("set", "splunk_certificate", "-----BEGIN CERTIFICATE-----\n" + "A" * 2000)
        shown = self.run_script("show").splitlines()
        self.assertEqual(shown[1], "test_server_enabled (03, 04): true")
        self.assertRegex(shown[0], r"^splunk_certificate \(03, 05\): -----BEGIN CERTIFICATE----- A+\.\.\. \(2,028 characters\)$")

    def test_a_setting_is_taken_away(self):
        self.run_script("set", "short", "acme")
        self.run_script("set", "loc", "euw")
        self.assertIn("no longer kept", self.run_script("unset", "short"))
        self.assertEqual(self.kept(), {"loc": "euw"})
        with self.assertRaisesRegex(SystemExit, "short is not kept for dev"):
            self.run_script("unset", "short")

    def test_each_environment_has_a_file_of_its_own(self):
        self.run_script("set", "short", "acme")
        with redirect_stdout(io.StringIO()):
            settings.main(["--workspace", "tst", "set", "short", "beta"])
        self.assertEqual(estate.setting("dev", "short"), "acme")
        self.assertEqual(estate.setting("tst", "short"), "beta")
        with self.assertRaisesRegex(SystemExit, "not the name of a workspace"):
            settings.main(["--workspace", "../dev", "show"])

    def test_a_file_that_is_not_settings_is_refused(self):
        (self.folder / "dev.tfvars.json").write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "has to hold one object"):
            self.run_script("show")
        (self.folder / "dev.tfvars.json").write_text("{", encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "is not JSON"):
            self.run_script("show")


class Handed(Folder):
    """What a command is given when it is run with the settings."""

    def test_terraform_is_given_each_setting_as_it_reads_one(self):
        self.run_script("set", "sentinel_tables", '["AuditLogs", "SigninLogs"]')
        self.run_script("set", "test_server_enabled", "true")
        self.run_script("set", "short", "acme")
        passed, kept, overridden = settings.environment("dev", {"PATH": "/usr/bin"})
        self.assertEqual(
            passed,
            {"PATH": "/usr/bin", "TF_VAR_sentinel_tables": '["AuditLogs","SigninLogs"]', "TF_VAR_short": "acme", "TF_VAR_test_server_enabled": "true"},
        )
        self.assertEqual((kept, overridden), (["sentinel_tables", "short", "test_server_enabled"], []))

    def test_the_environment_wins_and_is_named(self):
        self.run_script("set", "short", "acme")
        self.run_script("set", "loc", "euw")
        passed, kept, overridden = settings.environment("dev", {"TF_VAR_short": "beta"})
        self.assertEqual(passed, {"TF_VAR_short": "beta", "TF_VAR_loc": "euw"})
        self.assertEqual((kept, overridden), (["loc"], ["short"]))

    def test_a_command_runs_with_them_and_ends_as_it_ends(self):
        self.run_script("set", "short", "acme")
        ran = []

        def command(arguments, env, check):
            ran.append((arguments, env.get("TF_VAR_short"), env.get("TF_VAR_loc")))
            return types.SimpleNamespace(returncode=3)

        settings.os.environ["TF_VAR_loc"] = "euw"
        with unittest.mock.patch.object(settings.subprocess, "run", command), redirect_stderr(io.StringIO()) as said:
            with self.assertRaises(SystemExit) as ended:
                settings.main(["--workspace", "dev", "run", "--", "terraform", "plan"])
        self.assertEqual(ended.exception.code, 3)
        self.assertEqual(ran, [(["terraform", "plan"], "acme", "euw")])
        self.assertEqual(said.getvalue(), "Settings from dev.tfvars.json: short.\n")

    def test_with_nothing_kept_a_command_runs_as_it_would_have(self):
        with unittest.mock.patch.object(settings.subprocess, "run", lambda *_, **__: types.SimpleNamespace(returncode=0)), redirect_stderr(io.StringIO()) as said:
            with self.assertRaises(SystemExit) as ended:
                settings.main(["--workspace", "dev", "run", "--", "true"])
        self.assertEqual((ended.exception.code, said.getvalue()), (0, ""))


class Named(Folder):
    """The names the commands look for are the names the stacks give: each stack's tests pin the same ones."""

    def test_the_names_are_the_stacks_own(self):
        names = estate.Names("default")
        self.assertEqual(
            (names.platform_group, names.workspace_name, names.alerts_rule),
            ("rg-sym-uks-default-001", "log-sym-uks-default-001", "dcr-sym-uks-default-001"),
        )
        self.assertEqual((names.server_group, names.server), ("rg-sym-uks-default-002", "vm-app-sym-uks-default-002"))
        self.assertEqual((names.to_splunk_group, names.app), ("rg-sym-uks-default-003", "sp-sym-uks-default-splunk"))
        self.assertEqual(names.namespace("00000000-0000-0000-0000-000000000000"), "evhns-sym-uks-default-bclj-003")
        self.assertEqual(
            (names.to_sentinel_group, names.logic_app, names.events_rule),
            ("rg-sym-uks-default-004", "logic-sym-uks-default-004", "dcr-sym-uks-default-004"),
        )

    def test_names_follow_the_settings_and_then_the_environment(self):
        self.run_script("set", "short", "acme")
        self.assertEqual(estate.Names("dev").workspace_name, "log-acme-uks-dev-001")
        settings.os.environ["TF_VAR_loc"] = "euw"
        self.assertEqual(estate.Names("dev").workspace_name, "log-acme-euw-dev-001")

    def test_git_ignores_the_settings(self):
        ignored = (REPOSITORY / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertIn("*.tfvars.json", ignored)


if __name__ == "__main__":
    unittest.main()
