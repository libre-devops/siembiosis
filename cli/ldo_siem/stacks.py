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

AWS is a source only where a method is set, and 07-aws-to-sentinel is left out until then:

    ldo-siem set aws_method both   pull, push or both
    ldo-siem unset aws_method      AWS is left out again

That stack builds in AWS as well as in Azure, so a run that takes it stops, before anything is planned,
on a machine that is not signed in to AWS. A destroy of all takes it where a method is set, and where
the stack is still built though the method has been taken away since, and says so.

Where 02-splunk's server is in use, `apply all` stops once between the stacks: when the server is built
it asks it for its certificate and keeps that, so the stacks after it give it to Microsoft and set
Splunk's add-ons up with it. A server that is built again makes a new certificate, and this is what
carries it on. Nothing signs in to Microsoft with it when Splunk only pushes, so there it is not asked.

Azure changes nothing on a server that is not running. Where the test server was stopped, with
`ldo-siem server stop` or in the portal, an apply or a destroy that changes it starts it first and says
so. A plan starts nothing.

Microsoft Defender keeps a stream after the hub it streams to is deleted, and Terraform has no resource
for it. A destroy of 03-to-splunk, or of all, stops Defender's stream to this environment's hubs first.
"""

import json
import secrets
import shutil

from ldo_siem import aws, certificate, estate, server, stream, terraform

# The stack that builds the test server, the two that use it, and the one that sets its add-ons up.
SERVER, TO_SPLUNK, TO_SENTINEL, ADDONS = "02-splunk", "03-to-splunk", "04-to-sentinel", "06-splunk-addons"

# What 06-splunk-addons runs on this machine, beside the Azure CLI: an Ansible role, through a Bastion.
ADDONS_NEED = ("ansible-playbook", "ansible-galaxy", "jq", "ssh")

OPERATIONS = {
    "plan": "plan a stack, or all of them in order, against the remote state",
    "apply": "plan and apply a stack, or all of them in order",
    "destroy": "plan and destroy a stack, or all of them in reverse",
}


def listed(workspace):
    """Every stack, how to apply it, and why an apply of all leaves it out when it does."""
    why = terraform.left_out(workspace)
    return "\n".join(
        f"{folder}  (left out: {why[folder]})" if folder in why else f"{folder}  (ldo-siem apply {folder.partition('-')[2]})"
        for folder in terraform.built()
    )


def changes_server(workspace, operation, folders):
    """Whether a run over these folders changes something on the test server: its own two stacks, and
    04-to-sentinel where its Splunk is told what that stack built. A plan changes nothing."""
    if operation == "plan":
        return False
    return any(one in folders for one in terraform.SERVER_STACKS) or (TO_SENTINEL in folders and terraform.with_server(workspace))


def operate(workspace, operation, stack="all"):
    """One Terraform operation over a stack or all of them. What it returns is how the run ended."""
    folders = terraform.destroyed(workspace, stack) if operation == "destroy" else terraform.chosen(workspace, stack)
    if terraform.AWS in folders:
        if not terraform.aws_method(workspace) and terraform.named(stack) == "all":
            say(f"{terraform.AWS} is still built here, so it is destroyed too, though aws_method is no longer set.")
        aws.ready(terraform.AWS)
    if changes_server(workspace, operation, folders):
        # A destroy of everything, or of the server's own stack, leaves no server to charge for.
        say(server.wake(workspace, stays=not (operation == "destroy" and terraform.named(stack) in ("all", SERVER))))
    if operation == "apply" and terraform.named(stack) == "all" and terraform.with_server(workspace):
        return apply_with_the_server(workspace)
    if operation == "destroy" and terraform.named(stack) in ("all", TO_SENTINEL):
        say(server.let_go(workspace))
    if operation == "destroy" and terraform.named(stack) in ("all", TO_SPLUNK):
        say(stream.let_go(workspace))
    # The test server's Splunk follows 04-to-sentinel alone too: a destroy of all takes the server with it.
    follows = operation in ("apply", "destroy") and terraform.named(stack) == TO_SENTINEL and terraform.with_server(workspace)
    sent = follows and server.changes_built(estate.Names(workspace))
    ended = terraform.operate(workspace, operation, stack, folders)
    if follows and not ended:
        say(sync_back_followed(workspace, sent, going=operation == "destroy"))
    return ended


def sync_back_followed(workspace, sent, going=False):
    """Have the test server's Splunk send its changes back once the Logic App for them is there, and
    stop it once that Logic App has gone. Where there never was one, Splunk is left alone."""
    if terraform.sends_back(workspace) and not going:
        return server.send_back(workspace)
    return server.send_back(workspace, on=False) if sent else None


def say(*lines):
    """Print what was done between two runs, where something was."""
    for line in lines:
        if line:
            print(line, flush=True)


def apply_with_the_server(workspace):
    """Apply the stacks, and do between them what the test server needs, so that nothing is left to do by hand.

    Once the server is built it is given Splunk's files, and the certificate it made is kept for the
    stacks that hand it to Microsoft. Azure Monitor Agent fetches a rule 04-to-sentinel makes, so on a
    first apply the server is applied once more when that rule is there. The add-ons are set up last.
    """
    names, folders = estate.Names(workspace), terraform.taken(workspace)
    missing = [tool for tool in ADDONS_NEED if not shutil.which(tool)] if ADDONS in folders else []
    if missing:
        raise SystemExit(
            f"{ADDONS} is the last stack, and it runs an Ansible role through a Bastion: this machine has no {', '.join(missing)}.\n"
            "Install what is missing first, so the apply does not stop there with everything else built."
        )
    after = folders.index(SERVER) + 1
    sent = TO_SENTINEL in folders and server.changes_built(names)
    # The agent is wanted wherever events go to Sentinel, unless someone has kept it switched off.
    agent = TO_SENTINEL in folders and estate.setting(workspace, server.AGENT) != "false"
    waits = agent and not server.rule_there(names)
    say(server.let_in(workspace), None if waits or not agent else server.keep_agent(workspace))

    ended = terraform.run(workspace, "apply", ",".join(folders[:after]), {server.AGENT: "false"} if waits else None)
    if ended:
        return ended
    say(server.supply(workspace), certificate.follow(workspace) if TO_SPLUNK in folders else None)

    ended = rest_of(workspace, folders[after:], waits)
    if not ended and TO_SENTINEL in folders:
        say(sync_back_followed(workspace, sent))
    if not ended and folders == terraform.offered(workspace):
        say("Everything is applied. `ldo-siem prove all` sends something through every route and says whether it arrived.")
    return ended


def rest_of(workspace, rest, waits):
    """Apply the stacks after the server: in one run, or around a second apply of the server for its agent."""
    if not waits:
        return terraform.run(workspace, "apply", ",".join(rest)) if rest else 0
    ended = terraform.run(workspace, "apply", ",".join(folder for folder in rest if folder != ADDONS))
    if ended:
        return ended
    say(server.keep_agent(workspace))
    ended = terraform.run(workspace, "apply", SERVER)
    if ended or ADDONS not in rest:
        return ended
    return terraform.run(workspace, "apply", ADDONS)


def for_pipeline(workspace, stack="all"):
    """What a GitHub Actions run needs, in the form $GITHUB_ENV takes: each setting as Terraform reads
    it from the environment, and the stacks to run, in order, as JSON, named as the action names them.

    The test server is never among them. Its files are Splunk's, which are in no repository, so it is
    set up from a workstation, where `ldo-siem apply all` has them. SIEMBIOSIS_AWS says whether AWS's
    stack is among them, so that the run signs in to AWS only then.
    """
    if terraform.named(stack) in terraform.SERVER_STACKS:
        raise SystemExit(f"{terraform.named(stack)} is the test server's, which a pipeline does not set up. `ldo-siem apply all` does, from a workstation that has Splunk's files.")
    folders = [folder for folder in terraform.chosen(workspace, stack) if folder not in terraform.SERVER_STACKS]
    lines = []
    for name, value in sorted(estate.read_settings(workspace).items()):
        if not name.isidentifier():
            raise SystemExit(f"{name!r} is not a setting's name, so it is not handed to the run.")
        # A value may run over several lines, as a certificate does, so each is fenced by a word of its own.
        fence = f"siembiosis_{secrets.token_hex(8)}"
        lines.append(f"TF_VAR_{name}<<{fence}\n{estate.as_environment(value)}\n{fence}")
    # The action knows a stack by its folder's name without the number, and runs them in the order given.
    lines.append(f"SIEMBIOSIS_STACKS={json.dumps([folder.partition('-')[2] for folder in folders])}")
    # Whether the run has to sign in to AWS as well, which it does only for AWS's stack.
    lines.append(f"SIEMBIOSIS_AWS={'true' if terraform.AWS in folders else 'false'}")
    return "\n".join(lines)


def register(commands, shared):
    every = commands.add_parser("stacks", parents=[shared], help="list the stacks, in the order an apply takes them")
    every.set_defaults(run=lambda chosen: print(listed(chosen.workspace)))
    pipeline = commands.add_parser(
        "pipeline", parents=[shared], help="print the settings and the stacks for a GitHub Actions run, in the form $GITHUB_ENV takes",
        description="Print each setting kept as a TF_VAR_ variable, and SIEMBIOSIS_STACKS, the stacks an apply takes here as JSON, without the test server's. .github/workflows/deploy.yml appends it to $GITHUB_ENV.",
    )
    pipeline.add_argument("stack", nargs="?", default="all", help="a stack by its folder's name, with or without the number. Left out, every stack the environment takes")
    pipeline.set_defaults(run=lambda chosen: print(for_pipeline(chosen.workspace, chosen.stack)))
    for operation, does in OPERATIONS.items():
        one = commands.add_parser(operation, parents=[shared], help=does, description=__doc__.partition("\n\n")[2])
        one.add_argument("stack", nargs="?", default="all", help="a stack by its folder's name, with or without the number. Left out, every stack")
        one.set_defaults(run=lambda chosen, operation=operation: operate(chosen.workspace, operation, chosen.stack))
