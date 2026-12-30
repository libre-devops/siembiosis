#!/usr/bin/env python3
"""Tests for stacks/02-splunk/vm/siembiosis.py, the script that fetches files and a password on the VM.

Azure is played by a function that answers from a table, so nothing here uses a network.

Run: python3 -m unittest discover -s tests/scripts
"""

import importlib.util
import io
import json
import pathlib
import stat
import tempfile
import unittest
import unittest.mock
import urllib.error
from contextlib import redirect_stdout

REPOSITORY = pathlib.Path(__file__).resolve().parent.parent.parent
SCRIPT = REPOSITORY / "stacks" / "02-splunk" / "vm" / "siembiosis.py"

specification = importlib.util.spec_from_file_location("siembiosis", SCRIPT)
siembiosis = importlib.util.module_from_spec(specification)
specification.loader.exec_module(siembiosis)

ACCOUNT = "https://account.blob.core.windows.net"


def listing(*names, marker=""):
    blobs = "".join(f"<Blob><Name>{name}</Name></Blob>" for name in names)
    return f"<EnumerationResults><Blobs>{blobs}</Blobs><NextMarker>{marker}</NextMarker></EnumerationResults>".encode()


class Azure:
    """Answers each URL from a table, and records what was asked and with which token."""

    def __init__(self, answers):
        self.answers = answers
        self.asked = []

    def __call__(self, request, timeout):
        url = request.full_url
        self.asked.append((url, request.get_header("Authorization")))
        if url.startswith(siembiosis.IDENTITY):
            if request.get_header("Metadata") != "true":
                raise AssertionError("the identity endpoint refuses a request without the Metadata header")
            return io.BytesIO(json.dumps({"access_token": "token for " + url.partition("resource=")[2]}).encode())
        answer = self.answers[url]
        if isinstance(answer, list):
            answer = answer.pop(0)
        if isinstance(answer, int):
            raise urllib.error.HTTPError(url, answer, "refused", {}, None)
        return io.BytesIO(answer)


class OnTheVm(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        settings = self.root / "settings.json"
        settings.write_text(
            json.dumps({"storage_account": "account", "key_vault": "vault", "password_secret": "admin"})
        )
        for name, value in {
            "SETTINGS": settings,
            "FILES": self.root / "files",
            "SPLUNK_ENVIRONMENT": self.root / "splunk.env",
            "SPLUNK_PASSWORD": self.root / "splunk.password",
            "PAUSE_SECONDS": 0,
        }.items():
            patch = unittest.mock.patch.object(siembiosis, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def run_script(self, answers, *arguments):
        azure = Azure(answers)
        with unittest.mock.patch.object(siembiosis.urllib.request, "urlopen", azure), redirect_stdout(io.StringIO()) as printed:
            siembiosis.main(list(arguments))
        return azure, printed.getvalue()

    def splunk_answers(self, *names):
        return {
            f"{ACCOUNT}/splunk?restype=container&comp=list&marker=": listing(*names),
            **{f"{ACCOUNT}/splunk/{name}": f"content of {name}".encode() for name in names},
            "https://vault.vault.azure.net/secrets/admin?api-version=7.4": b'{"value": "Hunter2"}',
        }

    def test_splunk_gets_its_password_its_add_ons_and_its_licence(self):
        azure, printed = self.run_script(self.splunk_answers("ms-security.tgz", "Splunk.License", "cloud.spl"), "splunk")
        environment = self.root / "splunk.env"
        self.assertEqual(
            environment.read_text().splitlines(),
            [
                "SPLUNK_PASSWORD=Hunter2",
                "SPLUNK_APPS_URL=/tmp/siembiosis/cloud.spl,/tmp/siembiosis/ms-security.tgz",
                "SPLUNK_LICENSE_URI=/tmp/siembiosis/Splunk.License",
            ],
        )
        self.assertEqual(stat.S_IMODE(environment.stat().st_mode), 0o600)
        # The password on its own, for a role that sets Splunk up on the server as root.
        password = self.root / "splunk.password"
        self.assertEqual(password.read_text(), "Hunter2\n")
        self.assertEqual(stat.S_IMODE(password.stat().st_mode), 0o600)
        self.assertEqual((self.root / "files" / "splunk" / "cloud.spl").read_text(), "content of cloud.spl")
        self.assertNotIn("Hunter2", printed)
        tokens = {url.partition("?")[0]: token for url, token in azure.asked}
        self.assertEqual(tokens[f"{ACCOUNT}/splunk/cloud.spl"], "Bearer token for https%3A%2F%2Fstorage.azure.com%2F")
        self.assertEqual(tokens["https://vault.vault.azure.net/secrets/admin"], "Bearer token for https%3A%2F%2Fvault.azure.net")

    def test_splunk_starts_with_nothing_uploaded(self):
        self.run_script(self.splunk_answers(), "splunk")
        self.assertEqual((self.root / "splunk.env").read_text(), "SPLUNK_PASSWORD=Hunter2\n")

    def test_a_file_taken_out_of_storage_goes_from_the_server(self):
        self.run_script(self.splunk_answers("old.tgz"), "splunk")
        self.run_script(self.splunk_answers("new.tgz"), "splunk")
        self.assertEqual([path.name for path in (self.root / "files" / "splunk").iterdir()], ["new.tgz"])

    def test_every_page_of_a_long_list_is_read(self):
        answers = self.splunk_answers("one.tgz", "two.tgz")
        answers[f"{ACCOUNT}/splunk?restype=container&comp=list&marker="] = listing("one.tgz", marker="a/b")
        answers[f"{ACCOUNT}/splunk?restype=container&comp=list&marker=a%2Fb"] = listing("two.tgz")
        self.run_script(answers, "splunk")
        self.assertEqual({path.name for path in (self.root / "files" / "splunk").iterdir()}, {"one.tgz", "two.tgz"})

    def test_a_name_that_leaves_the_folder_is_refused(self):
        for name in ("../passwd", "folder/app.tgz", ".hidden", "a app.tgz"):
            with self.subTest(name), self.assertRaisesRegex(SystemExit, "rename the blob"):
                self.run_script({f"{ACCOUNT}/defender?restype=container&comp=list&marker=": listing(name)}, "defender")

    def test_two_licences_are_refused(self):
        with self.assertRaisesRegex(SystemExit, "one Splunk licence"):
            self.run_script(self.splunk_answers("a.lic", "b.License"), "splunk")

    def test_a_role_still_being_applied_is_waited_for(self):
        answers = {
            f"{ACCOUNT}/defender?restype=container&comp=list&marker=": [403, 403, listing("mdatp_onboard.json")],
            f"{ACCOUNT}/defender/mdatp_onboard.json": b"{}",
        }
        _, printed = self.run_script(answers, "defender")
        self.assertEqual(printed.count("HTTP 403, asking again"), 2)
        self.assertTrue((self.root / "files" / "defender" / "mdatp_onboard.json").exists())
        self.assertFalse((self.root / "splunk.env").exists())
        self.assertFalse((self.root / "splunk.password").exists())

    def test_a_missing_container_is_not(self):
        with self.assertRaisesRegex(SystemExit, "HTTP 404"):
            self.run_script({f"{ACCOUNT}/defender?restype=container&comp=list&marker=": 404}, "defender")

    def test_waiting_ends(self):
        with unittest.mock.patch.object(siembiosis, "PATIENCE_SECONDS", 0), self.assertRaisesRegex(SystemExit, "HTTP 403"):
            self.run_script({f"{ACCOUNT}/defender?restype=container&comp=list&marker=": 403}, "defender")

    def test_anything_else_is_refused(self):
        for arguments in ([], ["other"], ["splunk", "defender"]):
            with self.subTest(arguments), self.assertRaisesRegex(SystemExit, "usage"):
                siembiosis.main(arguments)


if __name__ == "__main__":
    unittest.main()
