"""Print the address Splunk posts its alerts to, or make a new one.

    ldo-siem webhook show
    ldo-siem webhook rotate
    ldo-siem webhook show --for incidents
    ldo-siem webhook rotate --for incidents

The address is signed: whoever holds it can post an alert, from the addresses 04-to-sentinel lets call.
Keep it as you would a password. `rotate` makes a new signing key, so the address before it is refused
from then on, and every alert in Splunk that posts to the old one needs the new one. Terraform does not
hold the key, so no stack has to be applied.

With sync_back there is a second address, which `--for incidents` names: the one Splunk posts a change
to an incident to. The search SIEMbiosis: send changes to Microsoft Sentinel is what holds it, and on the
test server `rotate` gives that search the new one.
"""

import argparse
import json
import sys

from ldo_siem import estate

VERSION = "2019-05-01"

# What each address is for: the trigger Splunk posts to, and the Logic App that has it.
TRIGGERS = {"alerts": "When_a_Splunk_alert_fires", "incidents": "When_Splunk_changes_an_incident"}


def logic_app(names, purpose="alerts"):
    return names.incidents_logic_app if purpose == "incidents" else names.logic_app


def workflow(names, purpose="alerts"):
    """The Logic App's address in Azure. The Azure CLI fills in the subscription it is signed in to."""
    return f"/subscriptions/{{subscriptionId}}/resourceGroups/{names.to_sentinel_group}/providers/Microsoft.Logic/workflows/{logic_app(names, purpose)}"


def address(names, purpose="alerts"):
    """The address Splunk posts to, signature and all."""
    try:
        return estate.az(
            "rest", "--method", "post", "--url", f"{workflow(names, purpose)}/triggers/{TRIGGERS[purpose]}/listCallbackUrl?api-version={VERSION}",
            "--query", "value", "--output", "tsv", text=True,
        )
    except estate.Refused as refused:
        if estate.absent(refused):
            why = "04-to-sentinel is not applied with sync_back" if purpose == "incidents" else "04-to-sentinel is not applied"
            raise estate.Missing(f"There is no Logic App {logic_app(names, purpose)}: {why}") from None
        raise


def new_key(names, purpose="alerts"):
    """A new signing key for the Logic App, which puts every address signed with the last one out of use."""
    estate.az(
        "rest", "--method", "post", "--url", f"{workflow(names, purpose)}/regenerateAccessKey?api-version={VERSION}",
        "--headers", "Content-Type=application/json", "--body", json.dumps({"keyType": "Primary"}), "--output", "none", text=True,
    )


def show(chosen):
    print(address(estate.Names(chosen.workspace), chosen.purpose))


def rotate(chosen):
    names = estate.Names(chosen.workspace)
    before = address(names, chosen.purpose)
    new_key(names, chosen.purpose)
    after = address(names, chosen.purpose)
    if after == before:
        raise SystemExit("Azure took the request, but the address has not changed. Wait a minute and run `ldo-siem webhook show`.")
    print(after)
    if chosen.purpose == "incidents":
        print(
            "That is the new address. The one before it is refused from now on, so give this one to the Splunk team:\n"
            "the Webhook action of the search SIEMbiosis: send changes to Microsoft Sentinel needs it.",
            file=sys.stderr,
        )
        # Imported here: the server's own commands ask this module for the address.
        from ldo_siem import server, terraform

        if terraform.with_server(chosen.workspace) and terraform.sends_back(chosen.workspace):
            print(server.send_back(chosen.workspace, address=after), file=sys.stderr)
        return
    print(
        "That is the new address. The one before it is refused from now on, so give this one to the Splunk team:\n"
        "each alert's Webhook action needs it. Splunk's allow list does not change.",
        file=sys.stderr,
    )


def register(commands, shared):
    about = commands.add_parser(
        "webhook", help="print the address Splunk posts its alerts to, or make a new one",
        description=__doc__.partition("\n\n")[2], formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    actions = about.add_subparsers(dest="action", required=True, metavar="<action>")
    for name, run, text in (("show", show, "print the address"), ("rotate", rotate, "make a new address, and put the old one out of use")):
        action = actions.add_parser(name, parents=[shared], help=text)
        action.add_argument("--for", dest="purpose", choices=sorted(TRIGGERS), default="alerts", help="which address: the one for alerts, unless you say incidents, which sync_back builds")
        action.set_defaults(run=run)
