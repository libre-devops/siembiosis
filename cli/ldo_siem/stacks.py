"""Plan, apply or destroy the stacks, with the environment's settings.

    ldo-siem stacks
    ldo-siem plan platform
    ldo-siem apply to-splunk
    ldo-siem destroy all

Each runs scripts/Invoke-Stack.ps1, which plans through the LibreDevOpsHelpers PowerShell module against
the remote state, as the libre-devops/terraform-azure action does in a pipeline. It needs PowerShell 7,
that module, the Azure CLI signed in, and TFSTATE_RESOURCE_GROUP, TFSTATE_STORAGE_ACCOUNT and
TFSTATE_BLOB_CONTAINER saying where the state is kept. An apply shows its plan and then applies it
without a second question.

The direction setting says which way data moves, as Splunk sees it, and plan and apply take only the
stacks it needs:

    ldo-siem set direction pull    Microsoft to Splunk alone: 04-to-sentinel is left out
    ldo-siem set direction push    Splunk to Microsoft Sentinel alone: 03-to-splunk and 06-splunk-addons are
    ldo-siem unset direction       both, which is the default

A stack that is left out is not planned or applied by name either. Destroy takes whatever it is asked
for, since a stack built under another direction may still be there.

Where 02-splunk's server is in use, `apply all` stops once between the stacks: when the server is built
it asks it for its certificate and keeps that, so the stacks after it give it to Microsoft and set
Splunk's add-ons up with it. A server that is built again makes a new certificate, and this is what
carries it on. Nothing signs in to Microsoft with it when Splunk only pushes, so there it is not asked.
"""

from ldo_siem import certificate, estate, terraform

# The stack that builds the test server, which makes its own certificate on its first boot.
SERVER = "02-splunk"

OPERATIONS = {
    "plan": "plan a stack, or all of them in order, against the remote state",
    "apply": "plan and apply a stack, or all of them in order",
    "destroy": "plan and destroy a stack, or all of them in reverse",
}


def listed(workspace):
    """Every stack, how to apply it, and whether the direction leaves it out."""
    way = terraform.direction(workspace)
    return "\n".join(
        f"{folder}  (ldo-siem apply {folder.partition('-')[2]})" if folder not in terraform.LEFT_OUT[way] else f"{folder}  (left out: direction is {way})"
        for folder in terraform.built()
    )


def operate(workspace, operation, stack="all"):
    """One Terraform operation over a stack or all of them. What it returns is how the run ended."""
    if operation == "apply" and terraform.named(stack) == "all":
        way, folders = terraform.direction(workspace), terraform.taken(workspace)
        if way != "push" and SERVER in folders and estate.setting(workspace, "test_server_enabled") == "true":
            return apply_around_the_certificate(workspace, folders)
    return terraform.operate(workspace, operation, stack)


def apply_around_the_certificate(workspace, folders):
    """Apply the stacks, keeping the test server's certificate once the server is there to ask."""
    after = folders.index(SERVER) + 1
    ended = terraform.run(workspace, "apply", ",".join(folders[:after]))
    if ended:
        return ended
    print(certificate.follow(workspace), flush=True)
    return terraform.run(workspace, "apply", ",".join(folders[after:])) if folders[after:] else 0


def register(commands, shared):
    every = commands.add_parser("stacks", parents=[shared], help="list the stacks, in the order an apply takes them")
    every.set_defaults(run=lambda chosen: print(listed(chosen.workspace)))
    for operation, does in OPERATIONS.items():
        one = commands.add_parser(operation, parents=[shared], help=does, description=__doc__.partition("\n\n")[2])
        one.add_argument("stack", nargs="?", default="all", help="a stack by its folder's name, with or without the number. Left out, every stack")
        one.set_defaults(run=lambda chosen, operation=operation: operate(chosen.workspace, operation, chosen.stack))
