"""Give the test server what it needs from this machine: a way through to its storage, and Splunk's files.

    ldo-siem server upload                  what is beside the stacks
    ldo-siem server upload <file> ...       these files and no others
    ldo-siem server stop                    stop the server, so that Azure no longer charges for it by the hour
    ldo-siem server start                   start it again

Splunk's add-ons and licence are never in the repository, and neither is Defender's onboarding file. Put
them beside the stacks, where git ignores them, and upload takes them to the server's storage account:

    *.spl, *.tgz, *.tar.gz     Splunk's add-ons and apps
    *.lic, *.license           one Splunk licence
    mdatp_onboard.json         Microsoft Defender's onboarding file

It also packs the app that writes Splunk's events for Microsoft Sentinel, from 04-to-sentinel, unless the
direction is pull, and the app that keeps Sentinel's incidents in step, from 03-to-splunk, unless it is
push. Only a file that differs from what the account holds is sent, and nothing is ever deleted there.
When Splunk's files changed and Splunk is running, it is restarted with them.

`ldo-siem apply all` does this itself once 02-splunk is applied, so a server built from nothing starts
with everything. The account lets through the addresses in admin_ip_rules and no others.

A server that is stopped keeps its disk, and everything on it, and Splunk starts with it when it is
started. No route carries data while it is stopped. Azure changes nothing on a server that is not
running, so an apply or a destroy that changes the server starts it first, and says so.
"""

import base64
import gzip
import hashlib
import io
import ipaddress
import pathlib
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from ldo_siem import estate, terraform, webhook

# Who to ask for this machine's public address. LibreDevOpsHelpers asks the same, for the state account.
ADDRESS = "https://checkip.amazonaws.com"

SPLUNK_FILES = (".spl", ".tgz", ".tar.gz", ".lic", ".license")
DEFENDER_FILE = "mdatp_onboard.json"
EVENTS_APP = ("04-to-sentinel", "splunk-server", "siembiosis_events")

# The app that keeps each Sentinel incident's latest state in a lookup, and where it reads the rows
# from when the add-on's input writes to an index other than main.
INCIDENTS_APP = ("03-to-splunk", "splunk-server", "siembiosis_incidents")
# The search in that app that sends a change made in Splunk back, and how the server is told to switch
# it on or off. Splunk may be starting again with a new app, so the server asks until Splunk answers.
SENDS = "SIEMbiosis: send changes to Microsoft Sentinel"
SEND_BACK = """set -eu
umask 077
config=$(mktemp -p /run/siembiosis)
address=$(mktemp -p /run/siembiosis)
trap 'rm -f "$config" "$address"' EXIT
printf 'user = "admin:%s"\\n' "$(sed -e 's/[\\\\"]/\\\\&/g' /run/siembiosis/splunk.password)" > "$config"
printf '%s' '{address}' > "$address"
give_up=$(( $(date +%s) + 420 ))
while :; do
  code=$(curl -sk -m 60 -K "$config" -o /dev/null -w '%{{http_code}}' 'https://localhost:8089/servicesNS/nobody/siembiosis_incidents/saved/searches/{search}' -d is_scheduled={scheduled} -d actions=webhook --data-urlencode "action.webhook.param.url@$address" || true)
  if [ "$code" = 200 ] || [ "$(date +%s)" -ge "$give_up" ]; then break; fi
  sleep 15
done
printf '%s\\n' "$code"
"""
INCIDENTS_SOURCE = '[siembiosis_incidents_source]\ndefinition = index={index} sourcetype=mscs:azure:eventhub "SecurityIncident"\n'

AGENT = "azure_monitor_agent_enabled"

# Where Azure is asked which rules a machine is on, and the version of that question.
AZURE = "https://management.azure.com"
ASSOCIATIONS = "2022-06-01"

# How Azure names the power state of a server that is stopped and whose machine has been given back.
DEALLOCATED = "PowerState/deallocated"

# A new role or a new address on the account takes a minute or two to apply, and until then it says no.
PATIENCE_SECONDS = 180
PAUSE_SECONDS = 15

# Splunk reads its files when it starts, and starts only where its terms were accepted.
TAKE_UP = """
if [ -e /etc/siembiosis/splunk-terms-accepted ]; then
  systemctl restart --no-block splunk.service && echo restarting
else
  echo stopped
fi
"""


def address():
    """This machine's public address, as the internet sees it."""
    try:
        with urllib.request.urlopen(ADDRESS, timeout=30) as answer:
            return str(ipaddress.IPv4Address(answer.read().decode().strip()))
    except (urllib.error.URLError, TimeoutError, ValueError) as error:
        raise SystemExit(
            f"This machine's public address could not be found ({error}). Say what it is: `ldo-siem set admin_ip_rules '[\"<address>\"]'`."
        ) from error


def let_in(workspace):
    """Keep this machine's address as the one the server's vault and storage let through, where none is kept."""
    if estate.setting(workspace, "admin_ip_rules") is not None:
        return None
    here = address()
    estate.write_settings(workspace, {**estate.read_settings(workspace), "admin_ip_rules": [here]})
    return f"Kept as admin_ip_rules: {here}, this machine's address. The server's vault and storage account let it through, and nothing else."


def rule_there(names):
    """Whether 04-to-sentinel has made the rule Azure Monitor Agent fetches."""
    try:
        return bool(estate.az("resource", "list", "--resource-group", names.to_sentinel_group, "--name", names.events_rule, "--query", "[].id"))
    except estate.Refused as refused:
        if estate.absent(refused):
            return False
        raise


def keep_agent(workspace):
    """Keep Azure Monitor Agent switched on for the server, and say so when that is new."""
    if estate.setting(workspace, AGENT) == "true":
        return None
    estate.write_settings(workspace, {**estate.read_settings(workspace), AGENT: True})
    return f"Kept as {AGENT}: true. The rule the agent fetches is there, so 02-splunk puts the agent on the server."


def there(names):
    """The test server's power state, where there is a test server to stop or start."""
    state = estate.power(names)
    if state is None:
        raise SystemExit(f"There is no test server {names.server}: 02-splunk is not applied here.")
    return state


def stop(workspace):
    """Stop the test server and give its machine back, so that Azure charges for its disk and no more."""
    names = estate.Names(workspace)
    if there(names) == DEALLOCATED:
        return f"{names.server} is stopped already."
    estate.az("vm", "deallocate", "--resource-group", names.server_group, "--name", names.server, "--output", "none")
    return (
        f"Stopped {names.server}. Azure no longer charges for it by the hour: its disk is kept, with everything on it.\n"
        "No route carries data while it is stopped, and `ldo-siem status` and 05-observability's alerts say so.\n"
        "`ldo-siem server start` starts it, and so does an apply or a destroy that changes it."
    )


def start(workspace):
    """Start the test server. Splunk starts with it."""
    names = estate.Names(workspace)
    if there(names) == estate.RUNNING:
        return f"{names.server} is running already."
    estate.az("vm", "start", "--resource-group", names.server_group, "--name", names.server, "--output", "none")
    return f"Started {names.server}. Splunk starts with it where its terms were accepted, and takes a few minutes to answer."


def wake(workspace, stays=True):
    """Start the test server where it is there and not running, and say so. Nothing where it runs, or is not there.

    Azure changes nothing on a server that is not running: it refuses to add or remove an extension or a
    run command, and to run a script. So a run that changes the server would stop part way through.
    `stays` is whether the server is still there when the run has ended, and so is charged for again.
    """
    names = estate.Names(workspace)
    state = estate.power(names)
    if state in (None, estate.RUNNING):
        return None
    estate.az("vm", "start", "--resource-group", names.server_group, "--name", names.server, "--output", "none")
    said = f"Started {names.server}, which was {state.partition('/')[2]}: Azure changes nothing on a server that is not running."
    return f"{said} It is charged for by the hour again, and `ldo-siem server stop` stops it." if stays else said


def let_go(workspace):
    """Take the test server off the rule 04-to-sentinel made, and say so. Nothing where it is on no such rule.

    02-splunk puts the server on that rule and 04-to-sentinel is destroyed first, and Azure deletes no
    rule a machine is still on. A machine somebody else put on the rule is theirs, and is left there:
    Azure names it when it refuses.
    """
    names = estate.Names(workspace)
    machine = f"/subscriptions/{estate.subscription()}/resourceGroups/{names.server_group}/providers/Microsoft.Compute/virtualMachines/{names.server}"
    try:
        on = estate.az("rest", "--method", "get", "--url", f"{AZURE}{machine}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={ASSOCIATIONS}", "--query", "value[].{id: id, rule: properties.dataCollectionRuleId}")
    except estate.Refused as refused:
        if estate.absent(refused):
            return None
        raise
    rule = f"/resourceGroups/{names.to_sentinel_group}/providers/Microsoft.Insights/dataCollectionRules/{names.events_rule}".lower()
    taken = [found["id"] for found in on or [] if (found["rule"] or "").lower().endswith(rule)]
    if not taken:
        return None
    for association in taken:
        estate.az("rest", "--method", "delete", "--url", f"{AZURE}{association}?api-version={ASSOCIATIONS}")
    # With no rule to fetch there is no agent to keep: the next apply of everything keeps it again.
    kept = estate.read_settings(workspace)
    if kept.pop(AGENT, None) is not None:
        estate.write_settings(workspace, kept)
    return f"Took {names.server} off the rule {names.events_rule}, which Azure does not delete while a machine is on it. {AGENT} is no longer kept."


def changes_built(names):
    """Whether the Logic App that changes incidents is in Azure, whatever sync_back says now."""
    try:
        estate.az("rest", "--method", "get", "--url", f"{webhook.workflow(names, 'incidents')}?api-version={webhook.VERSION}", "--query", "name", "--output", "tsv", text=True)
    except estate.Refused as refused:
        if estate.absent(refused):
            return False
        raise
    return True


def send_back(workspace, on=True, address=None):
    """Have the test server's Splunk send its changes to Microsoft Sentinel, or stop it.

    The search that sends them is given the Logic App's address and put on its schedule, or taken off it
    and left with no address. The address is a secret: it goes to the server in a file only root reads.
    """
    names = estate.Names(workspace)
    address = (address or webhook.address(names, "incidents")).strip() if on else ""
    if "'" in address or "\n" in address:
        raise SystemExit("Azure gave an address for the Logic App that cannot be passed on safely. `ldo-siem webhook rotate --for incidents` makes a new one.")
    answered, complained = estate.on_server(names, SEND_BACK.format(address=address, scheduled=int(on), search=urllib.parse.quote(SENDS, safe="")))
    if answered != "200":
        raise SystemExit(f"Splunk on {names.server} did not take the change to the search {SENDS}: HTTP {answered or 'nothing'}. {complained}".rstrip())
    if on:
        return f"Splunk on {names.server} sends each change made to an incident there to {names.incidents_logic_app}, every five minutes."
    return f"Splunk on {names.server} sends no change back: the search {SENDS} is off its schedule."


def beside(folder=None):
    """The files beside the stacks that the server takes, by the container each goes to."""
    found = {"splunk": [], "defender": []}
    for file in sorted((folder or estate.REPOSITORY).iterdir()):
        if file.is_file():
            sort(file, found)
    return found


def sort(file, found):
    """Put a file with the container it goes to, or refuse one the server has no use for."""
    if file.name.lower().endswith(SPLUNK_FILES):
        found["splunk"].append(file)
    elif file.name == DEFENDER_FILE:
        found["defender"].append(file)
    else:
        return False
    return True


def given(files):
    """The files someone named, by the container each goes to."""
    found = {"splunk": [], "defender": []}
    for file in files:
        if not file.is_file():
            raise SystemExit(f"There is no file {file}.")
        if not sort(file, found):
            raise SystemExit(f"{file.name} is nothing the server takes: an add-on (.spl, .tgz), a licence (.lic, .license) or {DEFENDER_FILE}.")
    return found


def plain(member):
    """A file in the pack as anyone would pack it, so that two machines make the same pack."""
    member.uid = member.gid = member.mtime = 0
    member.uname = member.gname = ""
    member.mode = 0o755 if member.isdir() or member.mode & 0o100 else 0o644
    return member


def packed(folder, more=None):
    """A Splunk app's folder as the .tgz Splunk installs. The same folder always makes the same bytes.

    `more` is what one environment adds to the app: a file's place in the app, and what it holds.
    """
    whole = io.BytesIO()
    with gzip.GzipFile(fileobj=whole, mode="wb", mtime=0) as zipped, tarfile.open(fileobj=zipped, mode="w", format=tarfile.PAX_FORMAT) as pack:
        for path in [folder, *sorted(folder.rglob("*"))]:
            if "__pycache__" not in path.parts:
                pack.add(path, arcname=pathlib.PurePosixPath(folder.name, *path.relative_to(folder).parts).as_posix(), recursive=False, filter=plain)
        made = set()
        for place, content in sorted((more or {}).items()):
            inside = pathlib.PurePosixPath(folder.name, place)
            for above in reversed(inside.parents[:-2]):
                if above not in made and not folder.joinpath(*above.parts[1:]).is_dir():
                    made.add(above)
                    here = tarfile.TarInfo(above.as_posix())
                    here.type = tarfile.DIRTYPE
                    pack.addfile(plain(here))
            file = tarfile.TarInfo(inside.as_posix())
            file.size = len(content)
            pack.addfile(plain(file), io.BytesIO(content))
    return whole.getvalue()


def apps(workspace):
    """The apps of this repository an environment's Splunk takes, each with what the environment adds to it.

    The events app sends Splunk's events out, so a pull leaves it out. The incidents app reads what
    Microsoft sends in, so a push leaves it out.
    """
    way = terraform.direction(workspace)
    index = estate.setting(workspace, "splunk_index") or "main"
    return [
        (estate.STACKS.joinpath(*place), more)
        for place, taken, more in (
            (EVENTS_APP, way != "pull", None),
            (INCIDENTS_APP, way != "push", None if index == "main" else {"local/macros.conf": INCIDENTS_SOURCE.format(index=index).encode()}),
        )
        if taken and estate.STACKS.joinpath(*place).is_dir()
    ]


def fingerprint(file):
    """A file's MD5 as a storage account writes it."""
    return base64.b64encode(hashlib.md5(file.read_bytes(), usedforsecurity=False).digest()).decode()


def storage(*arguments):
    """Ask the storage account, again while a role or an address it was just given is still being applied."""
    give_up = time.monotonic() + PATIENCE_SECONDS
    while True:
        try:
            return estate.az("storage", "blob", *arguments, "--auth-mode", "login")
        except estate.Refused as refused:
            waiting = any(word in str(refused) for word in ("AuthorizationFailure", "AuthorizationPermissionMismatch", "blocked by network rules"))
            if not waiting or time.monotonic() >= give_up:
                raise SystemExit(
                    f"The server's storage account refused this machine: {refused}\n"
                    "It lets through the addresses in admin_ip_rules, once 02-splunk is applied with them, and whoever applied that stack."
                ) from refused
        time.sleep(PAUSE_SECONDS)


def sent(account, container, files):
    """Upload each file that differs from what the container holds, and name the ones that were sent."""
    if not files:
        return []
    held = {blob["name"]: blob["md5"] for blob in storage("list", "--account-name", account, "--container-name", container, "--query", "[].{name:name, md5:properties.contentSettings.contentMd5}")}
    changed = []
    for file in files:
        mark = fingerprint(file)
        if held.get(file.name) != mark:
            storage("upload", "--account-name", account, "--container-name", container, "--name", file.name, "--file", str(file), "--content-md5", mark, "--overwrite", "true")
            changed.append(file.name)
    return changed


def supply(workspace, files=()):
    """Take the server's files to its storage account, and have Splunk start again with what changed."""
    names = estate.Names(workspace)
    wanted = given(files) if files else beside()
    with tempfile.TemporaryDirectory() as scratch:
        for app, more in () if files else apps(workspace):
            pack = pathlib.Path(scratch) / f"{app.name}.tgz"
            pack.write_bytes(packed(app, more))
            wanted["splunk"].append(pack)
        if not any(wanted.values()):
            return "Nothing to upload: no add-on, licence or onboarding file is beside the stacks. Splunk starts without them."
        account = names.storage(estate.subscription())
        changed = {container: sent(account, container, found) for container, found in wanted.items()}
    said = []
    for container, found in wanted.items():
        same = [file.name for file in found if file.name not in changed[container]]
        if changed[container]:
            said.append(f"Uploaded to {account}, in {container}: {', '.join(changed[container])}.")
        if same:
            said.append(f"Already in {account}, in {container}: {', '.join(same)}.")
    if changed["splunk"]:
        answered, _ = estate.on_server(names, TAKE_UP)
        said.append("Splunk is starting again with them." if "restarting" in answered else "Splunk is not started on the server: it takes them when it is.")
    if changed["defender"]:
        said.append("Defender takes its file when it is switched on: `ldo-siem set defender_enabled true`, and apply 02-splunk.")
    return "\n".join(said)


def register(commands, shared):
    server = commands.add_parser(
        "server", parents=[shared], help="give the test server Splunk's files, and stop or start it", description=__doc__.partition("\n\n")[2],
        formatter_class=__import__("argparse").RawDescriptionHelpFormatter,
    )
    actions = server.add_subparsers(dest="action", required=True, metavar="<action>")
    upload = actions.add_parser("upload", parents=[shared], help="upload Splunk's add-ons and licence, and Defender's file, and restart Splunk with what changed")
    upload.add_argument("file", nargs="*", type=pathlib.Path, help="the files to upload. Left out, the ones beside the stacks")
    upload.set_defaults(run=lambda chosen: print(supply(chosen.workspace, chosen.file)))
    halt = actions.add_parser("stop", parents=[shared], help="stop the test server, so that Azure charges for its disk and no more")
    halt.set_defaults(run=lambda chosen: print(stop(chosen.workspace)))
    begin = actions.add_parser("start", parents=[shared], help="start the test server again, and Splunk with it")
    begin.set_defaults(run=lambda chosen: print(start(chosen.workspace)))
