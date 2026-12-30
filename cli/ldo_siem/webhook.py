"""Print the address Splunk posts its alerts to, or make a new one.

    ldo-siem webhook show
    ldo-siem webhook rotate

The address is signed: whoever holds it can post an alert, from the addresses 04-to-sentinel lets call.
Keep it as you would a password. `rotate` makes a new signing key, so the address before it is refused
from then on, and every alert in Splunk that posts to the old one needs the new one. Terraform does not
hold the key, so no stack has to be applied.
"""

import json
import sys

from ldo_siem import estate

TRIGGER = "When_a_Splunk_alert_fires"
VERSION = "2019-05-01"


def workflow(names):
    """The Logic App's address in Azure. The Azure CLI fills in the subscription it is signed in to."""
    return f"/subscriptions/{{subscriptionId}}/resourceGroups/{names.to_sentinel_group}/providers/Microsoft.Logic/workflows/{names.logic_app}"


def address(names):
    """The address Splunk posts to, signature and all."""
    try:
        return estate.az(
            "rest", "--method", "post", "--url", f"{workflow(names)}/triggers/{TRIGGER}/listCallbackUrl?api-version={VERSION}",
            "--query", "value", "--output", "tsv", text=True,
        )
    except estate.Refused as refused:
        if estate.absent(refused):
            raise estate.Missing(f"There is no Logic App {names.logic_app}: 04-to-sentinel is not applied") from None
        raise


def new_key(names):
    """A new signing key for the Logic App, which puts every address signed with the last one out of use."""
    estate.az(
        "rest", "--method", "post", "--url", f"{workflow(names)}/regenerateAccessKey?api-version={VERSION}",
        "--headers", "Content-Type=application/json", "--body", json.dumps({"keyType": "Primary"}), "--output", "none", text=True,
    )


def show(chosen):
    print(address(estate.Names(chosen.workspace)))


def rotate(chosen):
    names = estate.Names(chosen.workspace)
    before = address(names)
    new_key(names)
    after = address(names)
    if after == before:
        raise SystemExit("Azure took the request, but the address has not changed. Wait a minute and run `ldo-siem webhook show`.")
    print(after)
    print(
        "That is the new address. The one before it is refused from now on, so give this one to the Splunk team:\n"
        "each alert's Webhook action needs it. Splunk's allow list does not change.",
        file=sys.stderr,
    )


def register(commands, shared):
    about = commands.add_parser("webhook", help="print the address Splunk posts its alerts to, or make a new one", description=__doc__.partition("\n\n")[2])
    actions = about.add_subparsers(dest="action", required=True, metavar="<action>")
    actions.add_parser("show", parents=[shared], help="print the address").set_defaults(run=show)
    actions.add_parser("rotate", parents=[shared], help="make a new address, and put the old one out of use").set_defaults(run=rotate)
