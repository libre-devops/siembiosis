#!/usr/bin/env python3
"""Tests for `ldo-siem certificate`. The certificates are made here: enough of one to have a thumbprint and
a last day, and no key.

Run: python3 -m unittest discover -s tests/cli
"""

import base64
import datetime
import unittest

import support
from ldo_siem import certificate, estate

NOW = datetime.datetime(2026, 12, 30, 12, 0, tzinfo=datetime.timezone.utc)


made = support.made
OLD, NEW, NEWER = support.OLD, support.NEW, support.NEWER


def azure(server=None, registered=(), watched=True, applies=0, refuse=()):
    """An Azure with a test server that holds a certificate, and an app registration that holds some."""
    holds = {"server": server or OLD}

    def run_command(command):
        if "siembiosis-certificate" in command[command.index("--scripts") + 1]:
            holds["server"] = NEW
        return f"Enable succeeded: \n[stdout]\n{holds['server']}\n[stderr]\n"

    answers = [
        (("vm", "run-command", "invoke"), run_command),
        (("ad", "app", "credential", "list"), list(registered)),
        (("ad", "app", "list"), ["11111111-1111-1111-1111-111111111111"]),
        (("group", "exists"), "true" if watched else "false"),
    ]
    return support.Azure(*[(words, support.Refuse() if words[:2] == refuse else reply) for words, reply in answers], applies=applies)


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
        self.assertIn("ldo-siem certificate retire", str(refused.exception))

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


class Commands(support.Estate):
    def test_a_file_is_kept_as_the_certificate_alone(self):
        file = self.folder / "splunk.crt.pem"
        file.write_text("subject=CN = splunk\n" + NEW, encoding="utf-8")
        cloud = azure()
        self.assertIn("Kept as splunk_certificate", self.ldo_siem("certificate", "rotate", str(file), "--no-apply", azure=cloud))
        self.assertEqual(self.kept(), {"splunk_certificate": NEW})
        self.assertEqual((cloud.asked, cloud.applied), ([], []))

    def test_a_bundle_with_its_key_is_never_kept(self):
        file = self.folder / "siembiosis.bundle.pem"
        file.write_text(NEW + "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n", encoding="utf-8")
        cloud = azure()
        with self.assertRaisesRegex(SystemExit, "holds a private key"):
            self.ldo_siem("certificate", "rotate", str(file), azure=cloud)
        self.assertEqual((self.kept(), cloud.applied), ({}, []))

    def test_with_no_file_the_test_server_is_asked_for_its_own(self):
        cloud = azure(server=OLD)
        self.ldo_siem("certificate", "rotate", "--no-apply", azure=cloud)
        self.assertEqual(self.kept(), {"splunk_certificate": OLD})
        (asked,) = cloud.asked
        self.assertEqual(
            [cloud.argument(asked, option) for option in ("--resource-group", "--name", "--scripts")],
            ["rg-sym-uks-dev-002", "vm-app-sym-uks-dev-002", "cat /etc/siembiosis/siembiosis.crt.pem"],
        )

    def test_a_test_server_that_is_not_there_says_so(self):
        with self.assertRaisesRegex(SystemExit, "vm-app-sym-uks-dev-002 could not be asked: Forbidden"):
            self.ldo_siem("certificate", "rotate", azure=azure(refuse=("vm", "run-command")))

    def test_a_rotation_applies_what_holds_the_certificate_and_what_watches_it(self):
        estate.write_settings("dev", {"splunk_certificate": OLD, "sentinel_tables": ["AuditLogs"]})
        file = self.folder / "new.crt.pem"
        file.write_text(NEW, encoding="utf-8")
        cloud = azure(registered=[certificate.thumbprint(OLD), certificate.thumbprint(NEW)])
        printed = self.ldo_siem("certificate", "rotate", str(file), azure=cloud)
        both = {"splunk_certificate": OLD, "splunk_second_certificate": NEW, "sentinel_tables": '["AuditLogs"]'}
        self.assertEqual(cloud.applied, [("apply", "03-to-splunk", both), ("apply", "05-observability", both)])
        self.assertIn("Kept as splunk_second_certificate", printed)
        self.assertRegex(printed, rf"splunk_second_certificate: {certificate.thumbprint(NEW)}, .*, on sp-sym-uks-dev-splunk")
        self.assertEqual(self.ended, 0)

    def test_the_alerts_are_left_alone_where_they_were_never_applied(self):
        file = self.folder / "new.crt.pem"
        file.write_text(NEW, encoding="utf-8")
        cloud = azure(watched=False)
        printed = self.ldo_siem("certificate", "rotate", str(file), azure=cloud)
        self.assertEqual([stack for _, stack, _ in cloud.applied], ["03-to-splunk"])
        self.assertIn("05-observability is not applied in dev, so it is left alone.", printed)

    def test_an_apply_that_fails_stops_there_and_running_it_again_carries_on(self):
        file = self.folder / "new.crt.pem"
        file.write_text(NEW, encoding="utf-8")
        cloud = azure(applies=1)
        self.ldo_siem("certificate", "rotate", str(file), azure=cloud)
        self.assertEqual((self.ended, [stack for _, stack, _ in cloud.applied]), (1, ["03-to-splunk"]))
        self.assertIn("to-splunk did not apply", self.said)
        self.assertEqual(self.kept(), {"splunk_certificate": NEW})

        cloud.applies = 0
        self.assertIn("already kept", self.ldo_siem("certificate", "rotate", str(file), azure=cloud))
        self.assertEqual((self.ended, [stack for _, stack, _ in cloud.applied]), (0, ["03-to-splunk", "03-to-splunk", "05-observability"]))
        self.assertEqual(self.kept(), {"splunk_certificate": NEW})

    def test_a_change_over_on_the_test_server_from_end_to_end(self):
        cloud = azure(server=OLD)
        self.ldo_siem("certificate", "rotate", azure=cloud)
        self.assertEqual(self.ldo_siem("certificate", "new", azure=cloud), NEW)
        self.assertEqual(self.kept(), {"splunk_certificate": OLD})
        self.assertIn("Kept as splunk_second_certificate", self.ldo_siem("certificate", "rotate", azure=cloud))
        self.assertIn("No longer kept", self.ldo_siem("certificate", "retire", azure=cloud))
        self.assertEqual(self.kept(), {"splunk_second_certificate": NEW})
        self.assertEqual(cloud.applied[-2:], [("apply", "03-to-splunk", {"splunk_second_certificate": NEW}), ("apply", "05-observability", {"splunk_second_certificate": NEW})])

    def test_the_only_certificate_is_not_retired_and_nothing_is_applied(self):
        estate.write_settings("dev", {"splunk_certificate": OLD})
        cloud = azure()
        with self.assertRaisesRegex(SystemExit, "nothing to sign in with"):
            self.ldo_siem("certificate", "retire", azure=cloud)
        self.assertEqual((self.kept(), cloud.applied), ({"splunk_certificate": OLD}, []))

    def test_show_prints_the_certificate_and_nothing_else(self):
        self.assertEqual(self.ldo_siem("certificate", "show", azure=azure(server=OLD)), OLD)

    def test_a_new_pair_keeps_the_old_files_beside_it(self):
        cloud = azure(server=OLD)
        self.assertEqual(self.ldo_siem("certificate", "new", azure=cloud), NEW)
        (asked,) = cloud.asked
        script = cloud.argument(asked, "--scripts")
        self.assertIn('mv -f "siembiosis.$part.pem" "siembiosis.$part.previous.pem"', script)
        self.assertLess(script.index("previous.pem"), script.index("/usr/local/sbin/siembiosis-certificate"))
        self.assertEqual((self.kept(), cloud.applied), ({}, []))

    def test_list_says_whether_microsoft_has_each_one(self):
        self.assertIn("No certificate is kept for dev", self.ldo_siem("certificate", "list", azure=azure()))
        estate.write_settings("dev", {"splunk_certificate": OLD, "splunk_second_certificate": NEW})
        stranger = "A" * 40
        in_base64 = base64.b64encode(bytes.fromhex(certificate.thumbprint(OLD))).decode()
        first, second, third = self.ldo_siem("certificate", "list", azure=azure(registered=[in_base64, stranger.lower()])).splitlines()
        self.assertRegex(first, rf"^splunk_certificate: {certificate.thumbprint(OLD)}, expires 2027-01-05, .*, on sp-sym-uks-dev-splunk$")
        self.assertRegex(second, r"^splunk_second_certificate: .* not on sp-sym-uks-dev-splunk yet: `ldo-siem apply to-splunk` puts it there$")
        self.assertEqual(third, f"sp-sym-uks-dev-splunk also holds {stranger}, which is not kept here.")

    def test_list_still_answers_when_entra_will_not(self):
        estate.write_settings("dev", {"splunk_certificate": OLD})
        self.assertIn("could not be asked whether it is there", self.ldo_siem("certificate", "list", azure=azure(refuse=("ad", "app"))))


if __name__ == "__main__":
    unittest.main()
