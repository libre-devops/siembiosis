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

from ldo_siem import estate, settings

RUNNER = estate.REPOSITORY / "scripts" / "Invoke-Stack.ps1"

# The stack that builds the test server, which makes its own certificate on its first boot.
SERVER = "02-splunk"

# The stacks each direction leaves out. Splunk pulls from Microsoft and pushes to Microsoft Sentinel.
LEFT_OUT = {
    "both": (),
    "pull": ("04-to-sentinel",),
    "push": ("03-to-splunk", "06-splunk-addons"),
}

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


def direction(workspace):
    """Which way data moves in an environment: both, pull or push."""
    chosen = estate.setting(workspace, "direction") or "both"
    if chosen not in LEFT_OUT:
        raise SystemExit(f"direction is {chosen}. It has to be {', '.join(sorted(LEFT_OUT))}: `ldo-siem set direction both`.")
    return chosen


def taken(workspace):
    """The stacks an environment's direction takes, in the order an apply takes them."""
    left_out = LEFT_OUT[direction(workspace)]
    return [folder for folder in built() if folder not in left_out]


def listed(workspace):
    """Every stack, how to apply it, and whether the direction leaves it out."""
    way = direction(workspace)
    return "\n".join(
        f"{folder}  (ldo-siem apply {folder.partition('-')[2]})" if folder not in LEFT_OUT[way] else f"{folder}  (left out: direction is {way})"
        for folder in built()
    )


def run(workspace, operation, folders):
    """One Terraform operation over all, a stack's folder, or several with commas between them."""
    return settings.run_with(
        workspace,
        ["pwsh", "-NoProfile", "-File", str(RUNNER), "-Operation", operation, "-Stack", folders, "-Workspace", workspace],
    )


def operate(workspace, operation, stack="all"):
    """One Terraform operation over a stack or all of them. What it returns is how the run ended."""
    chosen = named(stack)
    if operation == "destroy":
        return run(workspace, operation, chosen)
    way, folders = direction(workspace), taken(workspace)
    if chosen != "all":
        if chosen not in folders:
            short = chosen.partition("-")[2]
            raise SystemExit(f"direction is {way}, which leaves {chosen} out. `ldo-siem set direction both` takes it, and `ldo-siem destroy {short}` removes one built before.")
        return run(workspace, operation, chosen)
    if operation == "apply" and way != "push" and SERVER in folders and estate.setting(workspace, "test_server_enabled") == "true":
        return apply_around_the_certificate(workspace, folders)
    return run(workspace, operation, "all" if folders == built() else ",".join(folders))


def apply_around_the_certificate(workspace, folders):
    """Apply the stacks, keeping the test server's certificate once the server is there to ask."""
    # certificate applies stacks itself, so it is not looked for until one is needed.
    from ldo_siem import certificate

    after = folders.index(SERVER) + 1
    ended = run(workspace, "apply", ",".join(folders[:after]))
    if ended:
        return ended
    print(certificate.follow(workspace), flush=True)
    return run(workspace, "apply", ",".join(folders[after:])) if folders[after:] else 0


def register(commands, shared):
    every = commands.add_parser("stacks", parents=[shared], help="list the stacks, in the order an apply takes them")
    every.set_defaults(run=lambda chosen: print(listed(chosen.workspace)))
    for operation, does in OPERATIONS.items():
        one = commands.add_parser(operation, parents=[shared], help=does, description=__doc__.partition("\n\n")[2])
        one.add_argument("stack", nargs="?", default="all", help="a stack by its folder's name, with or without the number. Left out, every stack")
        one.set_defaults(run=lambda chosen, operation=operation: operate(chosen.workspace, operation, chosen.stack))
