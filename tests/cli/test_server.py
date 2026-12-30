#!/usr/bin/env python3
"""Tests for `ldo-siem server upload`. The Azure CLI is played by a function, so nothing is uploaded.

Run: python3 -m unittest discover -s tests/cli
"""

import io
import tarfile
import unittest
import unittest.mock

import support
from ldo_siem import estate, server

ACCOUNT = "sasymuksdev" + estate.unique(support.SUBSCRIPTION) + "002"


def azure(blobs=(), splunk="restarting", storage=None):
    """An Azure with the server's storage account, holding some blobs, and a server that answers."""
    return support.Azure(
        (("vm", "run-command", "invoke"), f"Enable succeeded: \n[stdout]\n{splunk}\n[stderr]\n"),
        (("storage", "blob", "list"), storage or list(blobs)),
        (("storage", "blob", "upload"), storage or {}),
    )


def uploads(played):
    return [(played.argument(command, "--container-name"), played.argument(command, "--name")) for command in played.asked if "upload" in command]


class Upload(support.Estate):
    def setUp(self):
        super().setUp()
        patch = unittest.mock.patch.object(server, "PAUSE_SECONDS", 0)
        patch.start()
        self.addCleanup(patch.stop)
        # No app of this repository's, unless a test asks for them.
        self.apps = unittest.mock.patch.object(server, "apps", lambda workspace: [])
        self.apps.start()
        self.addCleanup(self.apps.stop)
        self.addon = self.folder / "addon_100.spl"
        self.addon.write_bytes(b"an add-on")

    def test_what_is_beside_the_stacks_goes_to_the_container_it_belongs_in(self):
        (self.folder / "Splunk.License").write_text("a licence")
        (self.folder / "Splunk.License:Zone.Identifier").write_text("left by a download")
        (self.folder / "mdatp_onboard.json").write_text("{}")
        (self.folder / "dev.tfvars").write_text("not for the server")
        played = azure()
        printed = self.ldo_siem("server", "upload", azure=played)
        self.assertEqual(uploads(played), [("splunk", "Splunk.License"), ("splunk", "addon_100.spl"), ("defender", "mdatp_onboard.json")])
        self.assertEqual({played.argument(command, "--account-name") for command in played.asked if "storage" in command}, {ACCOUNT})
        self.assertIn(f"Uploaded to {ACCOUNT}, in splunk: Splunk.License, addon_100.spl.", printed)
        self.assertIn("Splunk is starting again with them.", printed)
        self.assertIn("Defender takes its file when it is switched on", printed)

    def test_a_file_the_account_holds_already_is_not_sent_again_and_splunk_is_left_running(self):
        played = azure(blobs=[{"name": "addon_100.spl", "md5": server.fingerprint(self.addon)}])
        printed = self.ldo_siem("server", "upload", azure=played)
        self.assertEqual(uploads(played), [])
        self.assertEqual(printed, f"Already in {ACCOUNT}, in splunk: addon_100.spl.\n")
        self.assertFalse([command for command in played.asked if "run-command" in command])

    def test_a_file_that_changed_is_sent_with_its_fingerprint(self):
        played = azure(blobs=[{"name": "addon_100.spl", "md5": "b2xk"}])
        self.ldo_siem("server", "upload", azure=played)
        sent = next(command for command in played.asked if "upload" in command)
        self.assertEqual(played.argument(sent, "--content-md5"), server.fingerprint(self.addon))
        self.assertEqual(played.argument(sent, "--auth-mode"), "login")

    def test_a_server_where_splunk_is_not_started_is_not_restarted(self):
        printed = self.ldo_siem("server", "upload", azure=azure(splunk="stopped"))
        self.assertIn("Splunk is not started on the server: it takes them when it is.", printed)

    def test_files_that_are_named_are_the_only_ones_sent(self):
        other = self.folder / "elsewhere"
        other.mkdir()
        (other / "second_200.tgz").write_bytes(b"another add-on")
        played = azure()
        self.ldo_siem("server", "upload", str(other / "second_200.tgz"), azure=played)
        self.assertEqual(uploads(played), [("splunk", "second_200.tgz")])

    def test_a_file_the_server_has_no_use_for_is_refused_before_anything_is_sent(self):
        (self.folder / "notes.txt").write_text("notes")
        played = azure()
        with self.assertRaisesRegex(SystemExit, "notes.txt is nothing the server takes"):
            self.ldo_siem("server", "upload", str(self.addon), str(self.folder / "notes.txt"), azure=played)
        with self.assertRaisesRegex(SystemExit, "There is no file"):
            self.ldo_siem("server", "upload", str(self.folder / "missing.spl"), azure=played)
        self.assertEqual(played.asked, [])

    def test_with_nothing_beside_the_stacks_nothing_is_asked_of_azure(self):
        self.addon.unlink()
        played = azure()
        self.assertIn("Nothing to upload", self.ldo_siem("server", "upload", azure=played))
        self.assertEqual(played.asked, [])

    def test_each_app_is_packed_and_sent_where_its_direction_is_taken(self):
        self.apps.stop()
        self.addCleanup(self.apps.start)
        for way, sent in (
            ("both", ["siembiosis_events.tgz", "siembiosis_incidents.tgz"]),
            # Events go out and incidents come in, so each direction takes the one app.
            ("push", ["siembiosis_events.tgz"]),
            ("pull", ["siembiosis_incidents.tgz"]),
        ):
            self.ldo_siem("set", "direction", way)
            played = azure()
            self.ldo_siem("server", "upload", azure=played)
            self.assertEqual(uploads(played), [("splunk", "addon_100.spl"), *(("splunk", name) for name in sent)])

    def test_an_account_that_refuses_this_machine_says_what_lets_it_through(self):
        refused = support.Refuse("The request may be blocked by network rules of storage account. ErrorCode:AuthorizationFailure")
        with unittest.mock.patch.object(server, "PATIENCE_SECONDS", 0), self.assertRaisesRegex(SystemExit, "refused this machine.*\n.*admin_ip_rules"):
            self.ldo_siem("server", "upload", azure=azure(storage=refused))

    def test_an_account_that_says_no_for_another_reason_is_not_asked_again(self):
        played = azure(storage=support.Refuse("The specified container does not exist. ErrorCode:ContainerNotFound"))
        with self.assertRaisesRegex(SystemExit, "ContainerNotFound"):
            self.ldo_siem("server", "upload", azure=played)
        self.assertEqual(len([command for command in played.asked if "storage" in command]), 1)


class Packed(support.Estate):
    """An app, as the .tgz Splunk installs."""

    APP = estate.STACKS.joinpath(*server.EVENTS_APP)

    def test_the_same_folder_always_makes_the_same_pack(self):
        self.assertEqual(server.packed(self.APP), server.packed(self.APP))

    def test_the_pack_holds_the_app_under_its_own_name_and_nobody_in_particular_owns_it(self):
        with tarfile.open(fileobj=io.BytesIO(server.packed(self.APP)), mode="r:gz") as pack:
            members = pack.getmembers()
        self.assertEqual(members[0].name, "siembiosis_events")
        self.assertIn("siembiosis_events/default/app.conf", [member.name for member in members])
        self.assertEqual({(member.uid, member.gid, member.mtime, member.uname) for member in members}, {(0, 0, 0, "")})
        self.assertFalse([member.name for member in members if "__pycache__" in member.name])

    def test_the_app_for_incidents_reads_the_index_the_environment_keeps(self):
        incidents = estate.STACKS.joinpath(*server.INCIDENTS_APP)
        # With nothing kept the app is sent as it is, and reads main.
        self.assertEqual(dict(server.apps("dev"))[incidents], None)
        self.ldo_siem("set", "splunk_index", "security")
        more = dict(server.apps("dev"))[incidents]
        with tarfile.open(fileobj=io.BytesIO(server.packed(incidents, more)), mode="r:gz") as pack:
            members = pack.getmembers()
            said = pack.extractfile("siembiosis_incidents/local/macros.conf").read().decode()
        self.assertEqual(said, '[siembiosis_incidents_source]\ndefinition = index=security sourcetype=mscs:azure:eventhub "SecurityIncident"\n')
        # What is added is packed as the rest is: a folder for it, and nobody in particular owns it.
        added = {member.name: member for member in members}
        self.assertTrue(added["siembiosis_incidents/local"].isdir())
        self.assertEqual({(member.uid, member.gid, member.mtime, member.uname, member.mode & 0o777) for member in members if "local" in member.name}, {(0, 0, 0, "", 0o755), (0, 0, 0, "", 0o644)})
        self.assertEqual(server.packed(incidents, more), server.packed(incidents, more))


class Address(support.Estate):
    def test_an_answer_that_is_not_an_address_is_refused_with_what_to_set(self):
        answer = unittest.mock.MagicMock()
        answer.__enter__.return_value.read.return_value = b"<html>not an address</html>"
        with unittest.mock.patch.object(server.urllib.request, "urlopen", return_value=answer), self.assertRaisesRegex(SystemExit, "could not be found.*set admin_ip_rules"):
            server.address()

    def test_the_address_is_the_one_the_internet_sees(self):
        answer = unittest.mock.MagicMock()
        answer.__enter__.return_value.read.return_value = b"203.0.113.7\n"
        with unittest.mock.patch.object(server.urllib.request, "urlopen", return_value=answer):
            self.assertEqual(server.address(), "203.0.113.7")


class Power(support.Estate):
    """Stopping and starting the test server, and what a command says when it finds it stopped."""

    def azure(self, state, *more):
        return support.Azure(*more, (("vm", "get-instance-view"), state), (("vm deallocate",), ""), (("vm start",), ""))

    def did(self, played):
        return [command[2] for command in played.asked if command[2] in ("deallocate", "start")]

    def test_stop_gives_the_machine_back_and_says_what_stops_with_it(self):
        for state in ("PowerState/running", "PowerState/stopped"):
            played = self.azure(state)
            printed = self.ldo_siem("server", "stop", azure=played)
            self.assertEqual(self.did(played), ["deallocate"])
            self.assertIn("Stopped vm-app-sym-uks-dev-002", printed)
            self.assertIn("No route carries data while it is stopped", printed)
            self.assertIn("`ldo-siem server start` starts it", printed)

    def test_start_starts_a_server_that_is_not_running(self):
        for state in ("PowerState/deallocated", "PowerState/stopped"):
            played = self.azure(state)
            self.assertIn("Started vm-app-sym-uks-dev-002", self.ldo_siem("server", "start", azure=played))
            self.assertEqual(self.did(played), ["start"])

    def test_a_server_that_is_as_asked_already_is_left_alone(self):
        played = self.azure("PowerState/deallocated")
        self.assertIn("is stopped already", self.ldo_siem("server", "stop", azure=played))
        played_too = self.azure("PowerState/running")
        self.assertIn("is running already", self.ldo_siem("server", "start", azure=played_too))
        self.assertEqual(self.did(played) + self.did(played_too), [])

    def test_where_there_is_no_test_server_it_says_so(self):
        for action in ("stop", "start"):
            with self.assertRaisesRegex(SystemExit, "There is no test server vm-app-sym-uks-dev-002: 02-splunk is not applied here"):
                self.ldo_siem("server", action)

    def test_a_command_that_asks_a_stopped_server_says_how_to_start_it(self):
        refused = (("vm", "run-command", "invoke"), support.Refuse("(OperationNotAllowed) The operation requires the VM to be running."))
        with self.assertRaisesRegex(SystemExit, "vm-app-sym-uks-dev-002 is stopped, so nothing can be asked of it. `ldo-siem server start` starts it"):
            self.ldo_siem("certificate", "show", azure=self.azure("PowerState/deallocated", refused))
        # A server that is running and still says no is not called stopped: what Azure said is passed on.
        with self.assertRaisesRegex(SystemExit, "could not be asked: .OperationNotAllowed"):
            self.ldo_siem("certificate", "show", azure=self.azure("PowerState/running", refused))


if __name__ == "__main__":
    unittest.main()
