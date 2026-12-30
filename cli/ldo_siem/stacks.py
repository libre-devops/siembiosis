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
"""

from ldo_siem import estate, settings

RUNNER = estate.REPOSITORY / "scripts" / "Invoke-Stack.ps1"

OPERATIONS = {
    "plan": "plan a stack, or all of them in order, against the remote state",
    "apply": "plan and apply a stack, or all of them in order",
    "destroy": "plan and destroy a stack, or all of them in reverse",
}


def built():
    """The stacks that hold Terraform, in the order an apply takes them."""
    return sorted(folder.name for folder in estate.STACKS.iterdir() if any(folder.glob("*.tf")))


def named(stack):
    """A stack's folder, from its name with or without the number, or all."""
    if stack == "all":
        return stack
    for folder in built():
        if stack in (folder, folder.partition("-")[2]):
            return folder
    raise SystemExit(f"There is no stack {stack}. The stacks are: {', '.join(built())}.")


def operate(workspace, operation, stack="all"):
    """One Terraform operation over a stack or all of them. What it returns is how the run ended."""
    return settings.run_with(
        workspace,
        ["pwsh", "-NoProfile", "-File", str(RUNNER), "-Operation", operation, "-Stack", named(stack), "-Workspace", workspace],
    )


def register(commands, shared):
    listed = commands.add_parser("stacks", parents=[shared], help="list the stacks, in the order an apply takes them")
    listed.set_defaults(run=lambda chosen: print("\n".join(f"{folder}  (ldo-siem apply {folder.partition('-')[2]})" for folder in built())))
    for operation, does in OPERATIONS.items():
        one = commands.add_parser(operation, parents=[shared], help=does, description=__doc__.partition("\n\n")[2])
        one.add_argument("stack", nargs="?", default="all", help="a stack by its folder's name, with or without the number. Left out, every stack")
        one.set_defaults(run=lambda chosen, operation=operation: operate(chosen.workspace, operation, chosen.stack))
