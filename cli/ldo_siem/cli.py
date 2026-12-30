"""Look after a SIEMbiosis estate: its settings, its stacks, and whether its five routes still carry data.

    ldo-siem status                          each route, and what was found
    ldo-siem prove alerts                    send a marked alert through, and wait for it
    ldo-siem set sentinel_tables '["AuditLogs"]'
    ldo-siem apply to-splunk
    ldo-siem server upload
    ldo-siem certificate rotate splunk.crt.pem
    ldo-siem webhook rotate

It works on the stacks it sits beside, and finds what they built by the names they give things. Only the
standard library is used: whatever asks Azure does so through the Azure CLI's own sign-in, so run
`az login` first. `ldo-siem <command> --help` says what each command takes.
"""

import argparse
import os
import sys

from ldo_siem import certificate, hub, prove, server, settings, stacks, status, stream, webhook

# The order `ldo-siem --help` lists them in: what is run most comes first.
COMMANDS = (status, prove, settings, stacks, server, certificate, webhook, stream, hub)


def parser():
    """Every command, each with the workspace it works in."""
    # --workspace is taken before the command or after it. After it, it is left unset here, so that it
    # does not put the default back over one given before.
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--workspace", "-w", default=argparse.SUPPRESS, help="the environment, which is the Terraform workspace")

    whole = argparse.ArgumentParser(prog="ldo-siem", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    whole.add_argument(
        "--workspace", "-w", default=os.environ.get("TF_WORKSPACE", "dev"),
        help="the environment, which is the Terraform workspace. TF_WORKSPACE sets it, and it is dev otherwise",
    )
    commands = whole.add_subparsers(dest="command", required=True, metavar="<command>")
    for command in COMMANDS:
        command.register(commands, shared)
    return whole


def main(arguments=None):
    chosen = parser().parse_args(arguments)
    sys.exit(chosen.run(chosen))
