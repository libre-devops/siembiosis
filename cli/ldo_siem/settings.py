"""Keep an environment's settings, so that an apply next year needs nobody to remember them.

    ldo-siem settings
    ldo-siem set sentinel_tables '["AuditLogs", "SigninLogs"]'
    ldo-siem set alert_email_addresses '["soc@example.com"]'
    ldo-siem unset sentinel_tables
    ldo-siem run -- terraform -chdir=stacks/03-to-splunk plan

Terraform takes a variable away from the estate when an apply does not give it: the tables stop being
sent, the webhook closes, Splunk loses its certificate. So each setting is kept in <workspace>.tfvars.json
at the top of the repository, which git ignores, and plan, apply and destroy run with them.

A value is read as JSON when it is JSON, and as text otherwise. A variable already in the environment,
as TF_VAR_<name>, is left as it is: the environment wins, and the command says so.
"""

import json
import os
import pathlib
import subprocess
import sys

from ldo_siem import estate

# How much of a value is shown. A certificate is some two thousand characters.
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


def shown(workspace):
    """Each setting kept, where it goes and what it is."""
    settings = estate.read_settings(workspace)
    if not settings:
        return f"Nothing is kept for {workspace} yet. `ldo-siem set <name> <value>` keeps a setting."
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


def run_with(workspace, command, held=None):
    """Run a command with the settings in its environment, and end as it ends.

    A setting in held is given that value for this run alone, whatever is kept.
    """
    passed, kept, overridden = environment(workspace, {**os.environ, **{f"TF_VAR_{name}": value for name, value in (held or {}).items()}})
    file = estate.settings_file(workspace).name
    if kept:
        print(f"Settings from {file}: {', '.join(kept)}.", file=sys.stderr)
    if overridden:
        print(f"Set in the environment, so not taken from {file}: {', '.join(overridden)}.", file=sys.stderr)
    # What was said so far goes out first. Into a file or a pipeline's log it would otherwise wait in a
    # buffer, and turn up after everything the command wrote.
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        return subprocess.run(command, env=passed, check=False).returncode
    except FileNotFoundError as missing:
        raise SystemExit(f"{command[0]} is not on this machine, or not on PATH.") from missing


def keep(chosen):
    stacks = known(chosen.name)
    settings = estate.read_settings(chosen.workspace)
    settings[chosen.name] = chosen.file.read_text(encoding="utf-8") if chosen.file else value_of(chosen.value)
    estate.write_settings(chosen.workspace, settings)
    print(f"{chosen.name} is kept for {chosen.workspace}. Apply to use it: {', '.join(stacks)}.")


def drop(chosen):
    settings = estate.read_settings(chosen.workspace)
    if chosen.name not in settings:
        raise SystemExit(f"{chosen.name} is not kept for {chosen.workspace}.")
    del settings[chosen.name]
    estate.write_settings(chosen.workspace, settings)
    print(f"{chosen.name} is no longer kept for {chosen.workspace}. Apply for the stack's default.")


def launch(chosen):
    command = chosen.words[1:] if chosen.words[:1] == ["--"] else chosen.words
    if not command:
        raise SystemExit("run needs a command after --, such as: ldo-siem run -- terraform -chdir=stacks/01-platform plan")
    return run_with(chosen.workspace, command)


def register(commands, shared):
    show = commands.add_parser("settings", parents=[shared], help="show the settings kept for the environment")
    show.set_defaults(run=lambda chosen: print(shown(chosen.workspace)))

    put = commands.add_parser("set", parents=[shared], help="keep a setting, so every later apply has it")
    put.add_argument("name", help="a variable of one of the stacks")
    what = put.add_mutually_exclusive_group(required=True)
    what.add_argument("value", nargs="?", help="JSON for a list, an object, a number or true and false, and text otherwise")
    what.add_argument("--file", type=pathlib.Path, help="a file whose text is the value")
    put.set_defaults(run=keep)

    take = commands.add_parser("unset", parents=[shared], help="stop keeping a setting, so the stack's default applies")
    take.add_argument("name")
    take.set_defaults(run=drop)

    with_them = commands.add_parser("run", parents=[shared], help="run a command of your own with the settings in its environment")
    with_them.add_argument("words", nargs="...", metavar="-- command", help="the command, after --")
    with_them.set_defaults(run=launch)
