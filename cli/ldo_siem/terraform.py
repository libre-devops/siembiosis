"""Run Terraform over the stacks an environment's direction takes.

This is what the commands share: ldo-siem plan, apply and destroy, and the certificate commands, which
apply the stacks a certificate touches. Each run goes through scripts/Invoke-Stack.ps1, with the
environment's settings.
"""

from ldo_siem import aws, estate, settings

RUNNER = estate.REPOSITORY / "scripts" / "Invoke-Stack.ps1"

# The stacks each direction leaves out. Splunk pulls from Microsoft and pushes to Microsoft Sentinel.
LEFT_OUT = {
    "both": (),
    "pull": ("04-to-sentinel",),
    "push": ("03-to-splunk", "06-splunk-addons"),
}

# The test server and what is set up on it. An apply of all takes them only where the server is wanted.
SERVER_STACKS = ("02-splunk", "06-splunk-addons")

# AWS as a source. Its stack signs in to AWS as well as Azure, so nothing takes it until a method is set.
AWS = "07-aws-to-sentinel"
AWS_METHODS = ("both", "pull", "push")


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
    if chosen != "both" and sends_back(workspace):
        raise SystemExit(
            f"sync_back is true, and direction is {chosen}. A change goes back to Microsoft Sentinel through 04-to-sentinel, about an incident\n"
            "Splunk learnt of through 03-to-splunk, so it takes both: `ldo-siem set direction both`, or `ldo-siem unset sync_back`."
        )
    return chosen


def sends_back(workspace):
    """Whether a change made to an incident in Splunk is sent back to Microsoft Sentinel here."""
    return estate.setting(workspace, "sync_back") == "true"


def aws_method(workspace):
    """How AWS's logs reach Microsoft Sentinel here: both, pull or push. Nothing where AWS is not a source."""
    chosen = estate.setting(workspace, "aws_method")
    if chosen and chosen not in AWS_METHODS:
        raise SystemExit(f"aws_method is {chosen}. It has to be {', '.join(AWS_METHODS)}: `ldo-siem set aws_method both`.")
    return chosen or None


def offered(workspace):
    """The stacks this environment can have: every one, without AWS's until a method is set."""
    return [folder for folder in built() if folder != AWS or aws_method(workspace)]


def with_server(workspace):
    """Whether this environment has the test server 02-splunk builds."""
    return estate.setting(workspace, "test_server_enabled") == "true"


def left_out(workspace):
    """Each stack an apply of all leaves out here, and why."""
    way = direction(workspace)
    why = {folder: f"direction is {way}" for folder in LEFT_OUT[way]}
    if not with_server(workspace):
        for folder in SERVER_STACKS:
            why.setdefault(folder, "test_server_enabled is not true")
    if not aws_method(workspace):
        why[AWS] = "aws_method is not set"
    return why


def taken(workspace):
    """The stacks an apply of all takes here, in the order it takes them."""
    why = left_out(workspace)
    return [folder for folder in built() if folder not in why]


def run(workspace, operation, folders, held=None):
    """One Terraform operation over all, a stack's folder, or several with commas between them."""
    return settings.run_with(
        workspace,
        ["pwsh", "-NoProfile", "-File", str(RUNNER), "-Operation", operation, "-Stack", folders, "-Workspace", workspace],
        held,
    )


def chosen(workspace, stack="all"):
    """The folders a stack's name, or all, comes to here. A stack the direction leaves out is refused."""
    folder = named(stack)
    if folder == "all":
        return taken(workspace)
    way, short = direction(workspace), folder.partition("-")[2]
    if folder in LEFT_OUT[way]:
        raise SystemExit(f"direction is {way}, which leaves {folder} out. `ldo-siem set direction both` takes it, and `ldo-siem destroy {short}` removes one built before.")
    if folder == AWS and not aws_method(workspace):
        raise SystemExit(f"aws_method is not set, which leaves {folder} out. `ldo-siem set aws_method both` takes it, and `ldo-siem destroy {short}` removes one built before.")
    return [folder]


def destroyed(workspace, stack="all"):
    """The folders a destroy takes. It takes whatever it is asked for by name, since a stack built under
    other settings may still be there. All is every stack this environment can have, and AWS's too where
    it is still built though its method has been taken away since: nothing is left behind for want of a
    setting."""
    folder = named(stack)
    if folder != "all":
        return [folder]
    return built() if aws_method(workspace) or aws.remains(estate.Names(workspace)) else offered(workspace)


def operate(workspace, operation, stack="all", folders=None):
    """One Terraform operation over a stack, or all that are taken here, or the folders given. It
    returns how the run ended."""
    folders = folders or (destroyed(workspace, stack) if operation == "destroy" else chosen(workspace, stack))
    return run(workspace, operation, "all" if folders == built() else ",".join(folders))
