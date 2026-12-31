"""What the commands share: an environment's settings, the names the stacks give things, and the Azure CLI.

The settings of an environment are kept in <workspace>.tfvars.json at the top of the repository, which
git ignores. It is a Terraform variables file in JSON, for every stack at once: plan, apply and destroy
hand each stack the values it declares, so a later apply needs nobody to remember them.
"""

import hashlib
import json
import os
import pathlib
import re
import subprocess

REPOSITORY = pathlib.Path(__file__).resolve().parents[2]
STACKS = REPOSITORY / "stacks"

# What the stacks call things when nobody says otherwise.
DEFAULTS = {"short": "sym", "loc": "uks", "aws_loc": "euw2", "aws_region": "eu-west-2"}

LOGS = "https://api.loganalytics.io"


class Refused(SystemExit):
    """The Azure CLI said no. Left alone it ends the command with what Azure said."""


def settings_file(workspace):
    """Where an environment's settings are kept."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", workspace):
        raise SystemExit(f"{workspace} is not the name of a workspace: lowercase letters, digits and hyphens.")
    return REPOSITORY / f"{workspace}.tfvars.json"


def read_settings(workspace):
    """An environment's settings, by variable. Empty when none has been kept yet."""
    file = settings_file(workspace)
    if not file.exists():
        return {}
    try:
        found = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise SystemExit(f"{file.name} is not JSON: {error}") from error
    if not isinstance(found, dict):
        raise SystemExit(f"{file.name} has to hold one object, with a member for each variable.")
    return found


def write_settings(workspace, settings):
    """Keep an environment's settings, in order, where only you can read them."""
    file = settings_file(workspace)
    kept = {name: settings[name] for name in sorted(settings) if settings[name] is not None}
    file.touch(mode=0o600, exist_ok=True)
    file.write_text(json.dumps(kept, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def declared():
    """Every variable a stack declares, with the stacks that declare it."""
    found = {}
    for file in sorted(STACKS.glob("*/variables.tf")):
        for name in re.findall(r'^variable "([^"]+)"', file.read_text(encoding="utf-8"), flags=re.MULTILINE):
            found.setdefault(name, []).append(file.parent.name)
    return found


def as_environment(value):
    """A setting as Terraform reads it from a TF_VAR_ variable: text as it is, anything else as JSON."""
    return value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))


def setting(workspace, name):
    """One setting as text: the environment's, then the kept one, then the stacks' default."""
    if os.environ.get(f"TF_VAR_{name}"):
        return os.environ[f"TF_VAR_{name}"]
    kept = read_settings(workspace).get(name)
    return DEFAULTS.get(name) if kept is None else as_environment(kept)


def unique(subscription_id):
    """The four letters 03-to-splunk works out from the subscription, for names every customer shares."""
    return "".join("abcdefghijklmnop"[int(digit, 16)] for digit in hashlib.sha256(subscription_id.encode()).hexdigest()[:4])


class Names:
    """What each stack calls what it builds. The stacks' own tests hold them to the same names."""

    def __init__(self, workspace, short=None, loc=None):
        self.workspace = workspace
        self.short = short or setting(workspace, "short")
        self.loc = loc or setting(workspace, "loc")
        stem = f"{self.short}-{self.loc}-{workspace}"

        self.platform_group = f"rg-{stem}-001"
        self.workspace_name = f"log-{stem}-001"
        self.alerts_rule = f"dcr-{stem}-001"

        self.server_group = f"rg-{stem}-002"
        self.server = f"vm-app-{stem}-002"

        self.to_splunk_group = f"rg-{stem}-003"
        self.app = f"sp-{stem}-splunk"

        self.to_sentinel_group = f"rg-{stem}-004"
        self.logic_app = f"logic-{stem}-004"
        self.incidents_logic_app = f"logic-{stem}-incidents-004"
        self.events_rule = f"dcr-{stem}-004"

        self.observability_group = f"rg-{stem}-005"

        # What 07-aws-to-sentinel builds, in Azure and then in AWS, whose names hold AWS's Region.
        self.aws_group = f"rg-{stem}-007"
        self.aws_region = setting(workspace, "aws_region")
        aws_stem = f"{self.short}-{setting(workspace, 'aws_loc')}-{workspace}"
        self.aws_queue = f"sqs-{aws_stem}-cloudtrail"
        self.aws_function = f"lambda-{aws_stem}-push-to-sentinel"
        self._stem = stem

    def storage(self, subscription_id):
        """The test server's storage account, whose name holds the same four letters."""
        return f"sa{self._stem.replace('-', '')}{unique(subscription_id)}002"

    def namespace(self, subscription_id):
        """The Event Hubs namespace, whose name holds four letters worked out from the subscription."""
        return f"evhns-{self._stem}-{unique(subscription_id)}-003"


def az(*arguments, text=False):
    """What the Azure CLI answers: parsed JSON, or the text as it is."""
    done = subprocess.run(["az", *arguments, "--only-show-errors"], capture_output=True, text=True, check=False)
    if done.returncode:
        raise Refused(done.stderr.strip() or f"az {arguments[0]} failed.")
    if text:
        return done.stdout.strip()
    return json.loads(done.stdout) if done.stdout.strip() else None


class Missing(Refused):
    """A part of the estate is not there, so what depends on it is off and not at fault."""


def absent(refused):
    """Whether Azure said no because the thing asked about is not there."""
    return "notfound" in str(refused).lower().replace(" ", "")


# How Azure names the power state of a server that is running.
RUNNING = "PowerState/running"


def power(names):
    """The test server's power state, as Azure names it. None where there is no test server."""
    try:
        return az(
            "vm", "get-instance-view", "--resource-group", names.server_group, "--name", names.server,
            "--query", "instanceView.statuses[?starts_with(code, 'PowerState/')].code | [0]", "--output", "tsv", text=True,
        ) or None
    except Refused as refused:
        if absent(refused):
            return None
        raise


def stopped(names):
    """Whether the test server is there and not running. False where Azure will not say."""
    try:
        return power(names) not in (None, RUNNING)
    except Refused:
        return False


def on_server(names, script):
    """What a script prints on the test server, and what it complains of. Nothing can connect to the
    server, so Azure runs the script there, and it runs nothing on a server that is stopped."""
    try:
        said = az(
            "vm", "run-command", "invoke", "--command-id", "RunShellScript",
            "--resource-group", names.server_group, "--name", names.server,
            "--scripts", script, "--query", "value[0].message", "--output", "tsv", text=True,
        )
    except Refused as refused:
        if stopped(names):
            raise SystemExit(f"The test server {names.server} is stopped, so nothing can be asked of it. `ldo-siem server start` starts it.") from refused
        raise SystemExit(f"The test server {names.server} could not be asked: {refused}") from refused
    parts = re.search(r"\[stdout\]\n?(.*?)\n?\[stderr\]\n?(.*)", said, re.DOTALL)
    return (parts.group(1).strip(), parts.group(2).strip()) if parts else (said.strip(), "")


def subscription():
    """The subscription the Azure CLI is signed in to."""
    return az("account", "show", "--query", "id", "--output", "tsv", text=True)


def workspace_id(names):
    """The id queries are sent to, which is not the workspace's resource id."""
    try:
        return az(
            "monitor", "log-analytics", "workspace", "show",
            "--resource-group", names.platform_group, "--workspace-name", names.workspace_name,
            "--query", "customerId", "--output", "tsv", text=True,
        )
    except Refused as refused:
        if absent(refused):
            raise Missing(f"There is no workspace {names.workspace_name}: 01-platform is not applied") from None
        raise


def query(customer_id, kql, timespan="P2D"):
    """The rows a query returns from the workspace, each as a dictionary by column."""
    answer = az(
        "rest", "--method", "post", "--url", f"{LOGS}/v1/workspaces/{customer_id}/query", "--resource", LOGS,
        "--headers", "Content-Type=application/json", "--body", json.dumps({"query": kql, "timespan": timespan}),
    )
    table = answer["tables"][0]
    columns = [column["name"] for column in table["columns"]]
    return [dict(zip(columns, row)) for row in table["rows"]]
