#!/usr/bin/env python3
"""Tests for scripts/certificate.py. The Azure CLI is played by a function, the settings go to a temporary
folder, and the certificates are made here: enough of one to have a thumbprint and a last day, and no key.

Run: python3 -m unittest discover -s tests/scripts
"""

import base64
import datetime
import io
import json
import pathlib
import sys
import tempfile
import types
import unittest
import unittest.mock
from contextlib import redirect_stdout

REPOSITORY = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPOSITORY / "scripts"))

import certificate  # noqa: E402  (the path is set on the line above)
import estate  # noqa: E402

NOW = datetime.datetime(2026, 12, 30, 12, 0, tzinfo=datetime.timezone.utc)


def value(tag, content):
    """One value in a certificate's encoding. A length over 127 is written in the long form."""
    length = len(content)
    size = bytes([length]) if length < 0x80 else bytes([0x80 | ((length.bit_length() + 7) // 8)]) + length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + content


def made(expires, serial=1, versioned=True, padding=0):
    """A certificate's outline as PEM: a serial number, an issuer, two dates and nothing that signs."""
    after = value(0x18 if len(expires) == 15 else 0x17, expires.encode())
    validity = value(0x30, value(0x17, b"260101000000Z") + after)
    version = value(0xA0, value(0x02, b"\x02")) if versioned else b""
    issuer = value(0x30, value(0x0C, b"x" * padding))
    signed = value(0x30, version + value(0x02, bytes([serial])) + value(0x30, b"") + issuer + validity + value(0x30, b""))
    whole = value(0x30, signed + value(0x30, b"") + value(0x03, b"\x00"))
    body = base64.b64encode(whole).decode()
    lines = "\n".join(body[at : at + 64] for at in range(0, len(body), 64))
    return f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"


OLD = made("270105000000Z", serial=1)
NEW = made("270623101112Z", serial=2)
NEWER = made("280101000000Z", serial=3)


class Azure:
    """Answers as the Azure CLI would, and remembers what it was asked."""

    def __init__(self, server=OLD, registered=(), refuse=()):
        self.server, self.registered, self.refuse, self.asked = server, list(registered), refuse, []

    def __call__(self, command, **_):
        self.asked.append(command)
        words = " ".join(command[1:4])
        if any(words.startswith(one) for one in self.refuse):
            return types.SimpleNamespace(returncode=1, stdout="", stderr="Forbidden")
        if words.startswith("vm run-command invoke"):
            script = command[command.index("--scripts") + 1]
            if "siembiosis-certificate" in script:
                self.server = NEW
            answer = f"Enable succeeded: \n[stdout]\n{self.server}\n[stderr]\n"
        elif words.startswith("ad app list"):
            answer = json.dumps(["11111111-1111-1111-1111-111111111111"])
        elif words.startswith("ad app credential"):
            answer = json.dumps(self.registered)
        elif words.startswith("group exists"):
            answer = "true"
        else:
            raise AssertionError(f"nothing here should run: {words}")
        return types.SimpleNamespace(returncode=0, stdout=answer, stderr="")


class Reading(unittest.TestCase):
    def test_the_last_day_is_read_out_of_the_certificate(self):
        self.assertEqual(certificate.expires(NEW), datetime.datetime(2027, 6, 23, 10, 11, 12, tzinfo=datetime.timezone.utc))
        self.assertEqual(certificate.expires(made("21090218094553Z")).year, 2109)
        self.assertEqual(certificate.expires(made("270623101112Z", versioned=False, padding=300)), certificate.expires(NEW))

    def test_a_certificate_is_named_by_its_thumbprint(self):
        self.assertRegex(certificate.thumbprint(NEW), r"^[0-9A-F]{40}$")
        self.assertNotEqual(certificate.thumbprint(NEW), certificate.thumbprint(OLD))
        self.assertEqual(certificate.thumbprint(NEW), certificate.thumbprint(certificate.public("Bag Attributes\n" + NEW.replace("\n", "\r\n") + "more")))

    def test_it_is_described_with_the_days_it_has_left(self):
        self.assertEqual(certificate.describe(NEW, NOW), f"{certificate.thumbprint(NEW)}, expires 2027-06-23, in 174 days")
        self.assertIn("expires 2027-01-05, in 5 days", certificate.describe(OLD, NOW))
        self.assertIn("expires 2026-12-01, 29 days ago", certificate.describe(made("261201000000Z"), NOW))

    def test_a_private_key_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "holds a private key"):
            certificate.public(NEW + "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n")

    def test_what_is_not_a_certificate_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "not a certificate in PEM"):
            certificate.public("ssh-rsa AAAA")
        for broken in ("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"):
            with self.subTest(broken), self.assertRaisesRegex(SystemExit, "could not be read|not a certificate"):
                certificate.expires(broken)


class Places(unittest.TestCase):
    """Two places, and a certificate never moves from one to the other."""

    def test_the_first_certificate_takes_the_first_place(self):
        changed, said = certificate.add({"short": "acme"}, OLD)
        self.assertEqual(changed, {"short": "acme", "splunk_certificate": OLD})
        self.assertIn("Kept as splunk_certificate", said)

    def test_a_new_one_goes_beside_the_old_which_stays_where_it_is(self):
        changed, said = certificate.add({"splunk_certificate": OLD}, NEW)
        self.assertEqual(changed, {"splunk_certificate": OLD, "splunk_second_certificate": NEW})
        self.assertIn("Kept as splunk_second_certificate", said)

    def test_the_place_left_empty_is_taken_next(self):
        changed, _ = certificate.add({"splunk_second_certificate": NEW}, NEWER)
        self.assertEqual(changed, {"splunk_certificate": NEWER, "splunk_second_certificate": NEW})

    def test_adding_one_again_changes_nothing(self):
        before = {"splunk_certificate": OLD, "splunk_second_certificate": NEW}
        changed, said = certificate.add(before, NEW)
        self.assertIs(changed, before)
        self.assertIn("already kept, as splunk_second_certificate", said)

    def test_a_third_is_refused_until_one_is_retired(self):
        with self.assertRaisesRegex(SystemExit, "Two certificates are kept already") as refused:
            certificate.add({"splunk_certificate": OLD, "splunk_second_certificate": NEW}, NEWER)
        self.assertIn("just retire-certificate", str(refused.exception))

    def test_the_one_that_expires_sooner_is_retired_whichever_place_it_has(self):
        for first, second, left in ((OLD, NEW, "splunk_second_certificate"), (NEW, OLD, "splunk_certificate")):
            with self.subTest(left):
                changed, said = certificate.retire({"loc": "euw", "splunk_certificate": first, "splunk_second_certificate": second})
                self.assertEqual(changed, {"loc": "euw", left: NEW})
                self.assertIn(f"No longer kept: {certificate.thumbprint(OLD)}", said)
                self.assertIn(f"only {certificate.thumbprint(NEW)} signs in", said)

    def test_the_only_certificate_is_never_retired(self):
        for settings in ({}, {"splunk_second_certificate": NEW}):
            with self.subTest(settings), self.assertRaisesRegex(SystemExit, "nothing to sign in with"):
                certificate.retire(settings)


class Commands(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        for patch in (
            unittest.mock.patch.object(estate, "REPOSITORY", self.folder),
            unittest.mock.patch.dict(estate.os.environ, {}, clear=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def run_script(self, azure, *arguments):
        with unittest.mock.patch.object(estate.subprocess, "run", azure), redirect_stdout(io.StringIO()) as printed:
            certificate.main(["--workspace", "dev", *arguments])
        return printed.getvalue()

    def kept(self):
        return estate.read_settings("dev")

    def test_a_file_is_kept_as_the_certificate_alone(self):
        file = self.folder / "splunk.crt.pem"
        file.write_text("subject=CN = splunk\n" + NEW, encoding="utf-8")
        azure = Azure()
        self.assertIn("Kept as splunk_certificate", self.run_script(azure, "add", str(file)))
        self.assertEqual(self.kept(), {"splunk_certificate": NEW})
        self.assertEqual(azure.asked, [])

    def test_a_bundle_with_its_key_is_never_kept(self):
        file = self.folder / "siembiosis.bundle.pem"
        file.write_text(NEW + "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n", encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "holds a private key"):
            self.run_script(Azure(), "add", str(file))
        self.assertEqual(self.kept(), {})

    def test_with_no_file_the_test_server_is_asked_for_its_own(self):
        azure = Azure(server=OLD)
        for name in ([], [""]):
            with self.subTest(name):
                self.run_script(azure, "add", *name)
                self.assertEqual(self.kept(), {"splunk_certificate": OLD})
        (asked, _) = azure.asked
        self.assertEqual(
            [asked[asked.index(option) + 1] for option in ("--resource-group", "--name", "--scripts")],
            ["rg-sym-uks-dev-002", "vm-app-sym-uks-dev-002", "cat /etc/siembiosis/siembiosis.crt.pem"],
        )

    def test_a_test_server_that_is_not_there_says_so(self):
        with self.assertRaisesRegex(SystemExit, "vm-app-sym-uks-dev-002 could not be asked: Forbidden"):
            self.run_script(Azure(refuse=("vm run-command",)), "add")

    def test_show_prints_the_certificate_and_nothing_else(self):
        self.assertEqual(self.run_script(Azure(server=OLD), "show"), OLD)

    def test_a_new_pair_keeps_the_old_files_beside_it(self):
        azure = Azure(server=OLD)
        self.assertEqual(self.run_script(azure, "new"), NEW)
        (asked,) = azure.asked
        script = asked[asked.index("--scripts") + 1]
        self.assertIn('mv -f "siembiosis.$part.pem" "siembiosis.$part.previous.pem"', script)
        self.assertLess(script.index("previous.pem"), script.index("/usr/local/sbin/siembiosis-certificate"))
        self.assertEqual(self.kept(), {})

    def test_a_change_over_from_end_to_end(self):
        azure = Azure(server=OLD)
        self.run_script(azure, "add")
        self.run_script(azure, "new")
        self.assertIn("Kept as splunk_second_certificate", self.run_script(azure, "add"))
        self.assertIn("already kept", self.run_script(azure, "add"))
        self.assertEqual(self.kept(), {"splunk_certificate": OLD, "splunk_second_certificate": NEW})
        self.assertIn("No longer kept", self.run_script(azure, "retire"))
        self.assertEqual(self.kept(), {"splunk_second_certificate": NEW})

    def test_held_says_whether_microsoft_has_each_one(self):
        self.assertIn("No certificate is kept for dev", self.run_script(Azure(), "held"))
        estate.write_settings("dev", {"splunk_certificate": OLD, "splunk_second_certificate": NEW})
        stranger = "A" * 40
        in_base64 = base64.b64encode(bytes.fromhex(certificate.thumbprint(OLD))).decode()
        first, second, third = self.run_script(Azure(registered=[in_base64, stranger.lower()]), "held").splitlines()
        self.assertRegex(first, rf"^splunk_certificate: {certificate.thumbprint(OLD)}, expires 2027-01-05, .*, on sp-sym-uks-dev-splunk$")
        self.assertRegex(second, r"^splunk_second_certificate: .* not on sp-sym-uks-dev-splunk yet: apply to-splunk$")
        self.assertEqual(third, f"sp-sym-uks-dev-splunk also holds {stranger}, which is not kept here.")

    def test_held_still_answers_when_entra_will_not(self):
        estate.write_settings("dev", {"splunk_certificate": OLD})
        self.assertIn("could not be asked whether it is there", self.run_script(Azure(refuse=("ad app",)), "held"))

    def test_watched_says_whether_the_alerts_are_applied(self):
        azure = Azure()
        with self.assertRaises(SystemExit) as ended:
            self.run_script(azure, "watched")
        self.assertEqual(ended.exception.code, 0)
        (asked,) = azure.asked
        self.assertEqual(asked[asked.index("--name") + 1], "rg-sym-uks-dev-005")


if __name__ == "__main__":
    unittest.main()
