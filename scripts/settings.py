#!/usr/bin/env python3
"""Keep an environment's settings, so that an apply next year needs nobody to remember them.

    settings.py show
    settings.py set sentinel_tables '["AuditLogs", "SigninLogs"]'
    settings.py set alert_email_addresses '["soc@example.com"]'
    settings.py set splunk_certificate --file splunk.crt.pem
    settings.py unset sentinel_tables
    settings.py run -- terraform -chdir=stacks/03-to-splunk plan

Terraform takes a variable away from the estate when an apply does not give it: the tables stop being
sent, the webhook closes, Splunk loses its certificate. So each setting is kept in <workspace>.tfvars.json
at the top of the repository, which git ignores, and `just plan`, `apply` and `destroy` run with them.

A value is read as JSON when it is JSON, and as text otherwise. A variable already in the environment,
as TF_VAR_<name>, is left as it is: the environment wins, and `run` says so.
"""

import argparse
import json
import os
import pathlib
import subprocess
import sys

import estate

# How much of a value `show` prints. A certificate is some two thousand characters.
SHOWN = 60


def value_of(text):
    """What somebody typed, as the value they meant: JSON when it is JSON, and text otherwise."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


def shortened(value):
    """A value in one line, short enough to read."""
    text = " ".join(estate.as_environment(value).split())
    return text if len(text) <= SHOWN else f"{text[:SHOWN]}... ({len(text):,} characters)"


def known(name):
    """The stacks that take a variable. A name none of them takes would be kept and never used."""
    stacks = estate.declared().get(name)
    if not stacks:
        raise SystemExit(f"No stack has a variable called {name}. Each stack's README lists its settings.")
    return stacks


def show(workspace):
    """Each setting kept, where it goes and what it is."""
    settings = estate.read_settings(workspace)
    if not settings:
        return f"Nothing is kept for {workspace} yet. `just set <name> <value>` keeps a setting."
    declared = estate.declared()
    lines = []
    for name in sorted(settings):
        stacks = ", ".join(stack.partition("-")[0] for stack in declared.get(name, [])) or "no stack takes it"
        lines.append(f"{name} ({stacks}): {shortened(settings[name])}")
    return "\n".join(lines)


def environment(workspace, existing):
    """The environment a command runs in, and which settings came from the file and which did not."""
    settings = estate.read_settings(workspace)
    passed = dict(existing)
    kept, overridden = [], []
    for name in sorted(settings):
        if existing.get(f"TF_VAR_{name}"):
            overridden.append(name)
        else:
            passed[f"TF_VAR_{name}"] = estate.as_environment(settings[name])
            kept.append(name)
    return passed, kept, overridden


def run(workspace, command):
    """Run a command with the settings in its environment, and end as it ends."""
    passed, kept, overridden = environment(workspace, os.environ)
    file = estate.settings_file(workspace).name
    if kept:
        print(f"Settings from {file}: {', '.join(kept)}.", file=sys.stderr)
    if overridden:
        print(f"Set in the environment, so not taken from {file}: {', '.join(overridden)}.", file=sys.stderr)
    return subprocess.run(command, env=passed, check=False).returncode


def main(arguments):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workspace", default=os.environ.get("TF_WORKSPACE", "dev"), help="the environment, which is the Terraform workspace")
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("show", help="every setting kept")
    put = actions.add_parser("set", help="keep a setting")
    put.add_argument("name")
    what = put.add_mutually_exclusive_group(required=True)
    what.add_argument("value", nargs="?", help="the value: JSON for a list, an object, a number or true and false")
    what.add_argument("--file", type=pathlib.Path, help="a file whose text is the value, such as a certificate")
    actions.add_parser("unset", help="stop keeping a setting, so the stack's default applies").add_argument("name")
    launch = actions.add_parser("run", help="run a command with the settings in its environment")
    launch.add_argument("command", nargs=argparse.REMAINDER)
    chosen = parser.parse_args(arguments)

    if chosen.action == "show":
        print(show(chosen.workspace))
    elif chosen.action == "set":
        stacks = known(chosen.name)
        settings = estate.read_settings(chosen.workspace)
        settings[chosen.name] = chosen.file.read_text(encoding="utf-8") if chosen.file else value_of(chosen.value)
        estate.write_settings(chosen.workspace, settings)
        print(f"{chosen.name} is kept for {chosen.workspace}. Apply to use it: {', '.join(stacks)}.")
    elif chosen.action == "unset":
        settings = estate.read_settings(chosen.workspace)
        if chosen.name not in settings:
            raise SystemExit(f"{chosen.name} is not kept for {chosen.workspace}.")
        del settings[chosen.name]
        estate.write_settings(chosen.workspace, settings)
        print(f"{chosen.name} is no longer kept for {chosen.workspace}. Apply for the stack's default.")
    else:
        command = chosen.command[1:] if chosen.command[:1] == ["--"] else chosen.command
        if not command:
            parser.error("run needs a command after --")
        sys.exit(run(chosen.workspace, command))


if __name__ == "__main__":
    main(sys.argv[1:])
