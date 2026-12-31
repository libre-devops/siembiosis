#!/usr/bin/env python3
"""Tests for `ldo-siem plan`, `apply` and `destroy`. PowerShell is played by a function, so nothing is applied.

Run: python3 -m unittest discover -s tests/cli
"""

import unittest
import unittest.mock

import support
from ldo_siem import certificate, estate, server, stacks

OLD, NEW, NEWER = support.OLD, support.NEW, support.NEWER

FOLDERS = ("01-platform", "02-splunk", "03-to-splunk", "04-to-sentinel", "05-observability", "06-splunk-addons")
# What a run of all is given where AWS is not a source: each stack by name, since all would take AWS's too.
EVERY = ",".join(FOLDERS)
HERE = "203.0.113.7"


def azure(server=NEW, applies=0, rule=True, blobs=(), more=()):
    """An Azure with a test server that holds a certificate, its storage account, and the rule its agent fetches."""

    def on_server(command):
        script = command[command.index("--scripts") + 1]
        said = server if "crt.pem" in script else "200" if "is_scheduled" in script else "restarting"
        return f"Enable succeeded: \n[stdout]\n{said}\n[stderr]\n"

    # What a test adds comes first: the words of a wider answer below are in many an address.
    return support.Azure(
        *more,
        (("vm", "get-instance-view"), "PowerState/running"),
        (("vm", "run-command", "invoke"), on_server),
        (("resource", "list"), ["/subscriptions/x/dcr"] if rule else support.Refuse("(ResourceGroupNotFound) Resource group could not be found.")),
        (("storage", "blob", "list"), list(blobs)),
        (("storage", "blob", "upload"), {}),
        applies=applies,
    )


# The Logic App that changes incidents, where it is built, and the address it gives Splunk.
ADDRESS = "https://prod-00.uksouth.logic.azure.com:443/workflows/abc/triggers/When_Splunk_changes_an_incident/paths/invoke?sig=secret"
CHANGES = ((("--method get", "Microsoft.Logic/workflows/", "-incidents-004?api-version"), "logic-sym-uks-dev-incidents-004"), (("rest", "When_Splunk_changes_an_incident/listCallbackUrl"), ADDRESS))


def told(played):
    """What the test server's Splunk was told about sending changes back: on or off, and whether with the address."""
    scripts = [played.argument(command, "--scripts") for command in played.asked if "run-command" in command]
    return [("on" if "is_scheduled=1" in script else "off", ADDRESS in script) for script in scripts if "is_scheduled" in script]


def ran(played):
    """Each run, without what it was given."""
    return [(operation, stack) for operation, stack, _ in played.applied]


class Stacks(support.Estate):
    def setUp(self):
        super().setUp()
        for folder in FOLDERS:
            (self.folder / "stacks" / folder).mkdir(parents=True)
            (self.folder / "stacks" / folder / "main.tf").write_text("")
        (self.folder / "stacks" / "07-not-built").mkdir()
        for patch in (
            unittest.mock.patch.object(server, "address", lambda: HERE),
            unittest.mock.patch.object(server, "PAUSE_SECONDS", 0),
            unittest.mock.patch.object(stacks.shutil, "which", lambda tool: f"/usr/bin/{tool}"),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_stacks_are_listed_in_the_order_an_apply_takes_them(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        listed = self.ldo_siem("stacks").splitlines()
        self.assertEqual(listed[0], "01-platform  (ldo-siem apply platform)")
        self.assertEqual(listed[-2], "06-splunk-addons  (ldo-siem apply splunk-addons)")
        self.assertEqual(listed[-1], "07-aws-to-sentinel  (left out: aws_method is not set)")
        self.assertEqual(len(listed), len(FOLDERS) + 1)

    def test_the_test_server_is_left_out_unless_it_is_asked_for(self):
        listed = self.ldo_siem("stacks").splitlines()
        self.assertEqual(listed[1], "02-splunk  (left out: test_server_enabled is not true)")
        self.assertEqual(listed[5], "06-splunk-addons  (left out: test_server_enabled is not true)")
        played = azure()
        self.ldo_siem("apply", azure=played)
        self.ldo_siem("plan", "all", azure=played)
        took = "01-platform,03-to-splunk,04-to-sentinel,05-observability"
        self.assertEqual(ran(played), [("apply", took), ("plan", took)])
        self.assertEqual(played.asked, [])

    def test_the_test_server_can_still_be_applied_by_name_before_it_is_switched_on(self):
        played = azure()
        self.ldo_siem("apply", "splunk", azure=played)
        self.assertEqual(ran(played), [("apply", "02-splunk")])

    def test_a_stack_is_named_with_its_number_or_without(self):
        played = azure()
        self.ldo_siem("plan", "to-splunk", azure=played)
        self.ldo_siem("apply", "06-splunk-addons", azure=played)
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("plan", "03-to-splunk"), ("apply", "06-splunk-addons")])

    def test_a_stack_that_is_not_there_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "There is no stack splunk-web"):
            self.ldo_siem("apply", "splunk-web")

    def test_a_server_that_is_there_already_takes_one_pass(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        played = azure(server=NEW)
        printed = self.ldo_siem("apply", "all", azure=played)
        self.assertEqual(ran(played), [("apply", "01-platform,02-splunk"), ("apply", "03-to-splunk,04-to-sentinel,05-observability,06-splunk-addons")])
        # This machine's address and the agent are kept before the server is applied, since its rule is there.
        self.assertEqual(played.applied[0][2]["admin_ip_rules"], f'["{HERE}"]')
        self.assertEqual(played.applied[0][2]["azure_monitor_agent_enabled"], "true")
        self.assertIn(f"Kept as admin_ip_rules: {HERE}", printed)
        self.assertIn("Kept as azure_monitor_agent_enabled: true", printed)

    def test_a_server_built_from_nothing_is_applied_again_for_its_agent_once_the_rule_is_there(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        played = azure(server=NEW, rule=False)
        self.ldo_siem("apply", azure=played)
        self.assertEqual(
            ran(played),
            [("apply", "01-platform,02-splunk"), ("apply", "03-to-splunk,04-to-sentinel,05-observability"), ("apply", "02-splunk"), ("apply", "06-splunk-addons")],
        )
        self.assertEqual([given.get("azure_monitor_agent_enabled") for _, _, given in played.applied], ["false", None, "true", "true"])
        self.assertIs(self.kept()["azure_monitor_agent_enabled"], True)

    def test_a_machine_that_cannot_run_the_last_stack_is_told_before_the_first(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        played = azure()
        with unittest.mock.patch.object(stacks.shutil, "which", lambda tool: None if tool.startswith("ansible") else "/usr/bin/x"):
            with self.assertRaisesRegex(SystemExit, "this machine has no ansible-playbook, ansible-galaxy"):
                self.ldo_siem("apply", azure=played)
            # Where the direction leaves the add-ons out, nothing of theirs is needed.
            self.ldo_siem("set", "direction", "push")
            self.ldo_siem("apply", azure=played)
        self.assertEqual(ran(played), [("apply", "01-platform,02-splunk"), ("apply", "04-to-sentinel,05-observability")])

    def test_when_everything_is_applied_it_says_how_to_prove_it(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.assertIn("Everything is applied. `ldo-siem prove all`", self.ldo_siem("apply", azure=azure()))
        self.ldo_siem("set", "direction", "pull")
        self.assertNotIn("prove all", self.ldo_siem("apply", azure=azure()))
        self.assertNotIn("prove all", self.ldo_siem("apply", azure=azure(applies=1)))

    def test_a_pipeline_is_given_the_settings_and_the_stacks_as_github_takes_them(self):
        self.ldo_siem("set", "direction", "pull")
        self.ldo_siem("set", "sentinel_tables", '["AuditLogs"]')
        self.ldo_siem("set", "splunk_certificate", NEW)
        lines = self.ldo_siem("pipeline").splitlines()
        self.assertEqual(lines[-2:], ['SIEMBIOSIS_STACKS=["platform", "to-splunk", "observability"]', "SIEMBIOSIS_AWS=false"])
        # A certificate runs over several lines, between a fence nothing else on the page repeats.
        opened = next(at for at, line in enumerate(lines) if line.startswith("TF_VAR_splunk_certificate<<"))
        fence = lines[opened].partition("<<")[2]
        closed = lines.index(fence, opened)
        self.assertEqual("\n".join(lines[opened + 1 : closed]), NEW)
        self.assertEqual(sum(line == fence for line in lines), 1)
        self.assertIn('["AuditLogs"]', lines)
        self.assertEqual(self.ldo_siem("pipeline", "to-splunk").splitlines()[-2], 'SIEMBIOSIS_STACKS=["to-splunk"]')
        with self.assertRaisesRegex(SystemExit, "direction is pull, which leaves 04-to-sentinel out"):
            self.ldo_siem("pipeline", "to-sentinel")

    def test_a_pipeline_is_never_given_the_test_server(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.assertEqual(
            self.ldo_siem("pipeline").splitlines()[-2],
            'SIEMBIOSIS_STACKS=["platform", "to-splunk", "to-sentinel", "observability"]',
        )
        for stack in ("splunk", "06-splunk-addons"):
            with self.assertRaisesRegex(SystemExit, "is the test server's, which a pipeline does not set up"):
                self.ldo_siem("pipeline", stack)

    def test_a_pipeline_is_handed_nothing_under_a_name_that_is_not_a_settings(self):
        estate.settings_file("dev").write_text('{"workspace_daily_quota_gb\\nINJECTED=1": 1}', encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "is not a setting's name"):
            self.ldo_siem("pipeline")

    def test_an_agent_someone_switched_off_stays_off(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "azure_monitor_agent_enabled", "false")
        played = azure(rule=False)
        self.ldo_siem("apply", azure=played)
        self.assertEqual(len(played.applied), 2)
        self.assertIs(self.kept()["azure_monitor_agent_enabled"], False)

    def test_an_address_that_is_kept_already_is_left_as_it_is(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "admin_ip_rules", '["198.51.100.4"]')
        printed = self.ldo_siem("apply", azure=azure())
        self.assertEqual(self.kept()["admin_ip_rules"], ["198.51.100.4"])
        self.assertNotIn("Kept as admin_ip_rules", printed)

    def test_the_server_is_given_its_files_before_the_stacks_that_follow_it(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        (self.folder / "addon_100.spl").write_bytes(b"an add-on")
        (self.folder / "Splunk.License").write_text("a licence")
        (self.folder / "notes.txt").write_text("not for the server")
        played = azure()
        printed = self.ldo_siem("apply", azure=played)
        uploaded = [played.argument(command, "--name") for command in played.asked if "upload" in command]
        self.assertEqual(uploaded, ["Splunk.License", "addon_100.spl", "siembiosis_events.tgz", "siembiosis_incidents.tgz"])
        self.assertIn("in splunk: Splunk.License, addon_100.spl, siembiosis_events.tgz, siembiosis_incidents.tgz.", printed)
        self.assertIn("Splunk is starting again with them.", printed)
        # The upload comes after the server's apply and before the next.
        self.assertLess(printed.index("Uploaded to"), printed.index("The test server's certificate"))

    def test_with_a_test_server_its_certificate_is_kept_before_the_stacks_that_use_it(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        played = azure(server=NEW)
        printed = self.ldo_siem("apply", "all", azure=played)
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
        # Nothing is uploaded to a server that is not there, and it is asked for no certificate.
        self.assertFalse([command for command in played.asked if "storage" in command or "run-command" in command])

    def test_pull_leaves_out_what_goes_to_sentinel(self):
        self.ldo_siem("set", "direction", "pull")
        played = azure()
        self.ldo_siem("apply", azure=played)
        self.ldo_siem("plan", "all", azure=played)
        took = "01-platform,03-to-splunk,05-observability"
        self.assertEqual(ran(played), [("apply", took), ("plan", took)])
        self.assertEqual(played.applied[0][2]["direction"], "pull")

    def test_push_leaves_out_what_goes_to_splunk_and_its_add_ons(self):
        self.ldo_siem("set", "direction", "push")
        played = azure()
        self.ldo_siem("apply", azure=played)
        self.assertEqual(ran(played), [("apply", "01-platform,04-to-sentinel,05-observability")])

    def test_push_asks_the_test_server_for_no_certificate(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "direction", "push")
        played = azure(server=NEW)
        self.ldo_siem("apply", "all", azure=played)
        self.assertEqual(ran(played), [("apply", "01-platform,02-splunk"), ("apply", "04-to-sentinel,05-observability")])
        self.assertFalse([command for command in played.asked if "crt.pem" in " ".join(command)])
        self.assertNotIn("splunk_certificate", self.kept())

    def test_pull_with_a_test_server_keeps_its_certificate_for_the_stacks_it_takes(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "direction", "pull")
        played = azure(server=NEW)
        printed = self.ldo_siem("apply", "all", azure=played)
        self.assertEqual(ran(played), [("apply", "01-platform,02-splunk"), ("apply", "03-to-splunk,05-observability,06-splunk-addons")])
        self.assertEqual(played.applied[1][2]["splunk_certificate"], NEW)
        # Nothing goes to Sentinel, so there is no agent to wait for, and the one app sent is the one for incidents.
        self.assertNotIn("azure_monitor_agent_enabled", self.kept())
        self.assertIn("in splunk: siembiosis_incidents.tgz.", printed)
        self.assertNotIn("siembiosis_events", printed)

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
        self.assertEqual([(operation, stack) for operation, stack, _ in played.applied], [("destroy", "03-to-splunk"), ("destroy", EVERY)])

    def test_the_list_says_which_stacks_the_direction_leaves_out(self):
        self.ldo_siem("set", "test_server_enabled", "true")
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
        # The apply asked whether the server it changes was running, and the plan asked nothing.
        self.assertEqual([command[1:3] for command in played.asked], [["vm", "get-instance-view"]])
        self.ldo_siem("destroy", "all", azure=played)
        self.assertEqual(ran(played), [("apply", "02-splunk"), ("plan", EVERY), ("destroy", EVERY)])

    def test_a_destroy_first_takes_the_test_server_off_the_rule_azure_would_not_delete(self):
        machine = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sym-uks-dev-002/providers/Microsoft.Compute/virtualMachines/vm-app-sym-uks-dev-002"
        ours = f"{machine}/providers/Microsoft.Insights/dataCollectionRuleAssociations/dcra-vminsights-vm-app-sym-uks-dev-002"
        theirs = f"{machine}/providers/Microsoft.Insights/dataCollectionRuleAssociations/somebody-elses"
        on = [
            # Azure gives a rule's id in whatever case it was written with.
            {"id": ours, "rule": "/subscriptions/0/resourcegroups/RG-SYM-UKS-DEV-004/providers/microsoft.insights/datacollectionrules/dcr-sym-uks-dev-004"},
            {"id": theirs, "rule": "/subscriptions/0/resourceGroups/rg-other/providers/Microsoft.Insights/dataCollectionRules/dcr-other"},
        ]
        for stack in ("all", "to-sentinel"):
            self.ldo_siem("set", "azure_monitor_agent_enabled", "true")
            played = azure(more=((("rest", "--method get", "dataCollectionRuleAssociations"), on), (("rest", "--method delete"), "")))
            printed = self.ldo_siem("destroy", stack, azure=played)
            self.assertIn("Took vm-app-sym-uks-dev-002 off the rule dcr-sym-uks-dev-004", printed)
            deleted = [played.argument(command, "--url") for command in played.asked if "delete" in command]
            self.assertEqual(deleted, [f"https://management.azure.com{ours}?api-version=2022-06-01"])
            # The rule goes after the machine is off it, and the agent is not kept for a rule that is gone.
            self.assertEqual(len(ran(played)), 1)
            self.assertNotIn("azure_monitor_agent_enabled", self.kept())

    def test_a_stopped_test_server_is_started_before_a_run_that_changes_it(self):
        # Azure adds and removes nothing on a server that is not running, so the run would stop part way.
        self.ldo_siem("set", "test_server_enabled", "true")
        for operation, stack, stays in (
            ("destroy", "all", False),
            ("destroy", "splunk", False),
            ("destroy", "to-sentinel", True),
            ("destroy", "splunk-addons", True),
            ("apply", "splunk", True),
            ("apply", "to-sentinel", True),
            ("apply", "all", True),
        ):
            for state in ("deallocated", "stopped"):
                with self.subTest(operation=operation, stack=stack, state=state):
                    started = []

                    def start(command, started=started):
                        # Nothing has been run yet when the server is started.
                        started.append(list(played.applied))
                        return ""

                    played = azure(more=((("vm", "get-instance-view"), f"PowerState/{state}"), (("vm start",), start)))
                    printed = self.ldo_siem(operation, stack, azure=played)
                    self.assertEqual(started, [[]])
                    self.assertIn(f"Started vm-app-sym-uks-dev-002, which was {state}", printed)
                    self.assertEqual("`ldo-siem server stop` stops it" in printed, stays)
                    self.assertTrue(played.applied)

    def test_a_run_that_leaves_the_test_server_alone_does_not_start_it(self):
        # There is nothing here to answer `az vm start`, so a run that asked for it would fail.
        self.ldo_siem("set", "test_server_enabled", "true")
        for arguments in (("plan",), ("plan", "splunk"), ("destroy", "observability"), ("apply", "platform"), ("apply", "to-splunk")):
            with self.subTest(arguments=arguments):
                played = azure(more=((("vm", "get-instance-view"), "PowerState/deallocated"),))
                self.assertNotIn("Started", self.ldo_siem(*arguments, azure=played))
                self.assertEqual([command for command in played.asked if "get-instance-view" in command], [])
        # Where Splunk is somebody else's, 04-to-sentinel tells no server anything, so none is started.
        self.ldo_siem("unset", "test_server_enabled")
        played = azure(more=((("vm", "get-instance-view"), "PowerState/deallocated"),))
        self.assertNotIn("Started", self.ldo_siem("apply", "to-sentinel", azure=played))
        self.assertNotIn("Started", self.ldo_siem("apply", azure=played))

    def test_a_test_server_that_is_running_or_is_not_there_is_left_as_it_is(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        for played in (azure(), azure(more=((("vm", "get-instance-view"), support.Refuse("(ResourceNotFound) The Resource was not found.")),))):
            self.assertNotIn("Started", self.ldo_siem("destroy", azure=played))
            self.assertEqual(ran(played), [("destroy", EVERY)])

    def test_a_destroy_first_stops_defenders_stream_to_the_hubs_it_takes(self):
        # Defender keeps a stream after its hub is deleted, and Terraform has no resource for it.
        namespace = estate.Names("dev").namespace(support.SUBSCRIPTION)
        hubs = "providers/Microsoft.EventHub/namespaces"
        streams = [
            # Defender gives a resource id in whatever case it was written with.
            {"id": "siembiosis", "eventHubProperties": {"eventHubResourceId": f"/subscriptions/{support.SUBSCRIPTION}/resourcegroups/RG-SYM-UKS-DEV-003/{hubs}/{namespace}", "name": "evh-defender"}},
            {"id": "somebody-elses", "eventHubProperties": {"eventHubResourceId": f"/subscriptions/{support.SUBSCRIPTION}/resourceGroups/rg-other/{hubs}/evhns-other", "name": "evh"}},
            {"id": "to-storage", "eventHubProperties": None, "storageAccountProperties": {"storageAccountResourceId": "/subscriptions/0/resourceGroups/rg-other/providers/Microsoft.Storage/storageAccounts/saother"}},
        ]
        for stack in ("all", "to-splunk"):
            with self.subTest(stack=stack):
                stopped = []

                def stop(command, stopped=stopped):
                    # The stream is stopped before anything is destroyed.
                    stopped.append((played.argument(command, "--url"), list(played.applied)))
                    return ""

                played = azure(more=((("--method get", "dataExportSettings"), {"value": streams}), (("--method delete", "dataExportSettings"), stop)))
                printed = self.ldo_siem("destroy", stack, azure=played)
                self.assertEqual(stopped, [("https://api.security.microsoft.com/api/dataExportSettings/siembiosis", [])])
                self.assertIn(f"Stopped Defender's stream to {namespace}", printed)
                self.assertEqual(len(ran(played)), 1)

    def test_a_destroy_goes_on_where_defender_will_not_say_what_it_streams(self):
        # Stopping a stream takes a Security Administrator, which whoever destroys the stacks need not be.
        played = azure(more=((("--method get", "dataExportSettings"), support.Refuse("Forbidden")),))
        printed = self.ldo_siem("destroy", azure=played)
        self.assertIn("Defender's streams could not be looked at", printed)
        self.assertIn("`ldo-siem stream remove` stops one, as a Security Administrator", printed)
        self.assertEqual(ran(played), [("destroy", EVERY)])

    def test_a_destroy_that_leaves_the_hubs_asks_defender_nothing(self):
        for arguments in (("destroy", "to-sentinel"), ("destroy", "platform"), ("apply", "to-splunk"), ("plan",)):
            played = azure()
            self.assertNotIn("Defender", self.ldo_siem(*arguments, azure=played))
            self.assertEqual([command for command in played.asked if "dataExportSettings" in " ".join(command)], [])
        # And where Defender streams nothing here, a destroy says nothing about it.
        self.assertNotIn("Defender", self.ldo_siem("destroy", azure=azure()))

    def test_a_destroy_that_leaves_the_rule_asks_nothing_about_the_server(self):
        played = azure()
        self.ldo_siem("destroy", "observability", azure=played)
        self.assertEqual(played.asked, [])
        # And where there is no server, or it is on no such rule, the destroy goes on and nothing is changed.
        self.ldo_siem("set", "azure_monitor_agent_enabled", "true")
        for on in ([], support.Refuse("(ResourceNotFound) The Resource was not found.")):
            played = azure(more=((("rest", "--method get", "dataCollectionRuleAssociations"), on),))
            self.assertNotIn("Took", self.ldo_siem("destroy", azure=played))
            self.assertEqual(ran(played), [("destroy", EVERY)])
            self.assertEqual(self.kept()["azure_monitor_agent_enabled"], True)

    def test_sync_back_has_the_test_server_send_its_changes_once_everything_is_applied(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "sync_back", "true")
        played = azure(more=CHANGES)
        printed = self.ldo_siem("apply", azure=played)
        self.assertEqual(told(played), [("on", True)])
        self.assertIn("Splunk on vm-app-sym-uks-dev-002 sends each change made to an incident there to logic-sym-uks-dev-incidents-004", printed)
        # The address is a secret, and the search is switched on only after the Logic App is built.
        self.assertNotIn("sig=", printed + self.said)
        last = [index for index, command in enumerate(played.asked) if "is_scheduled" in " ".join(command)][0]
        self.assertEqual(last, len(played.asked) - 1)
        self.assertEqual(played.applied[-1][2]["sync_back"], "true")

    def test_without_sync_back_the_test_server_is_told_nothing(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        played = azure()
        self.assertNotIn("an incident there", self.ldo_siem("apply", azure=played))
        self.assertEqual(told(played), [])

    def test_sync_back_taken_away_stops_the_test_server_sending(self):
        # The Logic App is there from an apply before, and sync_back is no longer kept.
        self.ldo_siem("set", "test_server_enabled", "true")
        played = azure(more=CHANGES)
        printed = self.ldo_siem("apply", azure=played)
        self.assertEqual(told(played), [("off", False)])
        self.assertIn("sends no change back: the search SIEMbiosis: send changes to Microsoft Sentinel is off its schedule", printed)
        self.assertFalse(any("listCallbackUrl" in " ".join(command) for command in played.asked))

    def test_the_stack_alone_is_followed_by_the_test_server_too(self):
        self.ldo_siem("set", "test_server_enabled", "true")
        self.ldo_siem("set", "sync_back", "true")
        played = azure(more=CHANGES)
        self.ldo_siem("apply", "to-sentinel", azure=played)
        self.assertEqual((ran(played), told(played)), ([("apply", "04-to-sentinel")], [("on", True)]))
        # A destroy of it takes the Logic App away, whatever sync_back says, so Splunk is stopped.
        played = azure(more=CHANGES)
        self.ldo_siem("destroy", "to-sentinel", azure=played)
        self.assertEqual((ran(played), told(played)), ([("destroy", "04-to-sentinel")], [("off", False)]))
        # A run that failed leaves Splunk as it was, and so does a plan.
        played = azure(more=CHANGES, applies=1)
        self.ldo_siem("apply", "to-sentinel", azure=played)
        self.ldo_siem("plan", "to-sentinel", azure=played)
        self.assertEqual(told(played), [])

    def test_without_a_test_server_splunk_is_somebody_elses_to_tell(self):
        self.ldo_siem("set", "sync_back", "true")
        played = azure(more=CHANGES)
        self.ldo_siem("apply", azure=played)
        self.ldo_siem("apply", "to-sentinel", azure=played)
        self.assertEqual((played.asked, played.applied[0][2]["sync_back"]), ([], "true"))

    def test_sync_back_takes_both_directions(self):
        self.ldo_siem("set", "sync_back", "true")
        for way in ("pull", "push"):
            self.ldo_siem("set", "direction", way)
            with self.assertRaisesRegex(SystemExit, f"sync_back is true, and direction is {way}"):
                self.ldo_siem("plan", azure=azure())
        self.ldo_siem("unset", "direction")
        self.ldo_siem("plan", azure=azure())
        self.assertEqual(self.ended, 0)


if __name__ == "__main__":
    unittest.main()
