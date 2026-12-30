"""Run Terraform over the stacks an environment's direction takes.

This is what the commands share: ldo-siem plan, apply and destroy, and the certificate commands, which
apply the stacks a certificate touches. Each run goes through scripts/Invoke-Stack.ps1, with the
environment's settings.
"""

from ldo_siem import estate, settings

RUNNER = estate.REPOSITORY / "scripts" / "Invoke-Stack.ps1"

# The stacks each direction leaves out. Splunk pulls from Microsoft and pushes to Microsoft Sentinel.
LEFT_OUT = {
    "both": (),
    "pull": ("04-to-sentinel",),
    "push": ("03-to-splunk", "06-splunk-addons"),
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


def run(workspace, operation, folders):
    """One Terraform operation over all, a stack's folder, or several with commas between them."""
    return settings.run_with(
        workspace,
        ["pwsh", "-NoProfile", "-File", str(RUNNER), "-Operation", operation, "-Stack", folders, "-Workspace", workspace],
    )


def operate(workspace, operation, stack="all"):
    """One Terraform operation over a stack, or all that the direction takes. It returns how the run ended."""
    chosen = named(stack)
    if operation == "destroy":
        return run(workspace, operation, chosen)
    way, folders = direction(workspace), taken(workspace)
    if chosen != "all":
        if chosen not in folders:
            short = chosen.partition("-")[2]
            raise SystemExit(f"direction is {way}, which leaves {chosen} out. `ldo-siem set direction both` takes it, and `ldo-siem destroy {short}` removes one built before.")
        return run(workspace, operation, chosen)
    return run(workspace, operation, "all" if folders == built() else ",".join(folders))
