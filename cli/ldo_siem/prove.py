"""Send something marked through a route, and wait for it at the other end.

    ldo-siem prove alerts
    ldo-siem prove alerts --from test-server
    ldo-siem prove events --from test-server
    ldo-siem prove events --from hand
    ldo-siem prove all
    ldo-siem prove sync
    ldo-siem prove aws

An alert is posted to the webhook as Splunk would post one, and looked for in SplunkAlerts_CL and then
among Microsoft Sentinel's incidents. An event is one line written to the folder Splunk writes events
to, and looked for in SplunkEvents_CL. Each carries a mark made for that run, so nothing older is
mistaken for it.

    --from here          post the alert from this machine, whose address has to be one the webhook lets call
    --from test-server   have the server 02-splunk builds send it, through Azure's run command
    --from hand          print what to run where Splunk runs, and wait for it to arrive

An alert leaves a real incident in Microsoft Sentinel, of Informational severity, named after the mark.
Close it when you have seen it.

The routes into Splunk end in Splunk. With the server 02-splunk builds, `prove all` looks there too: it
sends an event and an alert from the server, waits for the incident, and then asks Splunk for it, where
the add-ons bring it from Microsoft Graph and from Sentinel's hub. For a Splunk of your own,
`ldo-siem status` says whether Splunk reads the hubs, and `ldo-siem hub read` what is in them.

`prove sync` shows that Splunk follows Microsoft Sentinel. It raises an incident in Sentinel, waits for
it in Splunk's lookup siembiosis_incidents, then closes it in Sentinel with a reason, another severity
and an owner, and waits for the lookup to say the same. The incident it leaves is closed.

With sync_back it goes on to the way back, which takes about twenty minutes more. It asks Splunk to
reopen the incident and waits for Sentinel to say so. Then it changes the incident in Sentinel and, before
Splunk has heard, asks Splunk for another change, and waits for Splunk to drop its own: Sentinel leads.

`prove aws` shows each route 07-aws-to-sentinel built, with the AWS CLI, signed in. For the pull route it
makes one call to AWS that carries the mark, which CloudTrail records, and waits for that record in
AWSCloudTrail. For the push route it hands the function a finding that carries the mark, and waits for
it in AWSGuardDuty. Both are sent before either is waited for, and the wait is 30 minutes unless you
say, since CloudTrail takes five to fifteen minutes to write a log file. That shows the function, its sign-in to Microsoft and the rule in Azure. The finding
is ldo-siem's own, of the lowest severity, and says so. That GuardDuty's findings reach the function is
for a finding of GuardDuty's to show, since nothing else can raise one.
"""

import argparse
import datetime
import json
import shlex
import sys
import time
import urllib.error
import urllib.request
import uuid

from ldo_siem import aws, estate, terraform, webhook

# How often the workspace is asked, in seconds. A row takes a minute or two to be there to find.
EVERY = 15

EVENTS_FOLDER = "/var/siembiosis/events"

# Either table may not be there yet, in a workspace that has never had an incident. Then the answer is
# no rows, and not a refusal.
INCIDENT = """union isfuzzy=true
    (datatable (TimeGenerated: datetime, IncidentName: string, IncidentNumber: int, Severity: string, Title: string, ProviderName: string) []),
    (SecurityIncident | project TimeGenerated, IncidentName, IncidentNumber, Severity, Title, ProviderName)
| where Title contains "{mark}"
| summarize arg_max(TimeGenerated, IncidentNumber, Severity, ProviderName) by IncidentName"""

# Who made an incident says where it can be had. Defender makes the incidents of a workspace that is
# connected to the Defender portal, and Microsoft Graph holds those. Sentinel makes the rest itself.
BY_SENTINEL = "Azure Sentinel"

RAISED = """union isfuzzy=true
    (datatable (TimeGenerated: datetime, AlertName: string) []),
    (SecurityAlert | project TimeGenerated, AlertName)
| where AlertName contains "{mark}"
| take 1"""

# What each add-on calls what it brings into Splunk: incidents from Microsoft Graph, and rows from a hub.
FROM_GRAPH, FROM_HUB = "ms365:defender:incident", "mscs:azure:eventhub"

# The lookup the app siembiosis_incidents keeps, and where Microsoft Sentinel is asked for an incident.
LOOKUP = "siembiosis_incidents"
CHANGES = "siembiosis_incident_changes"
AZURE, INCIDENTS = "https://management.azure.com", "2024-09-01"

# Asks Splunk one search, on the server, until the answer is enough or the time is up. Splunk's
# password goes to curl in a file only root can read, and never on a command line.
ASK = """set -eu
umask 077
config=$(mktemp -p /run/siembiosis)
trap 'rm -f "$config"' EXIT
printf 'user = "admin:%s"\\n' "$(sed -e 's/[\\\\"]/\\\\&/g' /run/siembiosis/splunk.password)" > "$config"
give_up=$(( $(date +%s) + {seconds} ))
while :; do
  found=$(curl -sk -m 60 -K "$config" https://localhost:8089/services/search/jobs/export -d output_mode=csv --data-urlencode {search} | tail -n +2 | tr -d '"')
  if {enough}; then break; fi
  if [ "$(date +%s)" -ge "$give_up" ]; then break; fi
  sleep 15
done
printf '%s\\n' "$found"
"""


def mark(now=None):
    """A word no earlier run has used, and that no query mistakes for anything else."""
    return f"ldo-siem-proof-{(now or datetime.datetime.now(datetime.timezone.utc)):%Y%m%dt%H%M%Sz}"


def alert(marked):
    """What Splunk's webhook posts for one result of a search, carrying the mark."""
    return {
        "sid": marked,
        "search_name": f"SIEMbiosis proof {marked}",
        "app": "ldo-siem",
        "owner": "ldo-siem",
        "results_link": "",
        "result": {"severity": "informational", "note": "Sent by `ldo-siem prove alerts` to show the route works. Close the incident."},
    }


def event(marked, host, now=None):
    """A line as Splunk writes one to its events folder, carrying the mark."""
    moment = now or datetime.datetime.now(datetime.timezone.utc)
    return {"time": round(moment.timestamp(), 3), "host": host, "source": "ldo-siem", "sourcetype": "siembiosis:proof", "event": marked}


def event_file(folder, marked, now=None):
    """Where the line goes: the month's folder Splunk would use, a folder for the day, and a file of its own."""
    moment = now or datetime.datetime.now(datetime.timezone.utc)
    month = f"{folder.rstrip('/')}/year={moment:%Y}/month={moment:%m}"
    return month, f"{month}/day={moment:%d}/{marked}.ndjson"


def post_script(address, body):
    """The command that posts an alert. Its answer is the status code alone, so the address is never echoed."""
    return f"curl -sS -o /dev/null -w '%{{http_code}}' -H 'Content-Type: application/json' -d '{json.dumps(body)}' '{address}'"


def write_script(folder, marked, line):
    """The commands that put a line in the events folder, owned as the folder is so that whatever reads it can."""
    month, file = event_file(folder, marked)
    day = file.rpartition("/")[0]
    return "\n".join(
        (
            "set -eu",
            f"install -d -m 0750 '{day}'",
            f"printf '%s\\n' '{json.dumps(line)}' > '{file}'",
            f"chown -R --reference='{month}' '{day}'",
            "echo written",
        )
    )


def post_from_here(address, body):
    """Post an alert from this machine. The address is a secret, so no error repeats it."""
    request = urllib.request.Request(address, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=60) as answer:
            return answer.status
    except urllib.error.HTTPError as refused:
        with refused:
            code = refused.code
        if code in (401, 403):
            raise SystemExit(
                f"The webhook refused this machine (HTTP {code}): it lets only the addresses in splunk_ip_addresses call.\n"
                "Use `--from test-server` with the server 02-splunk builds, or `--from hand` and post it where Splunk runs."
            ) from None
        raise SystemExit(f"The webhook answered HTTP {code}.") from None
    except (urllib.error.URLError, TimeoutError) as failed:
        raise SystemExit(f"The webhook could not be reached: {getattr(failed, 'reason', failed)}") from None


def waited(seconds):
    return f"{int(seconds)} seconds" if seconds < 120 else f"{int(seconds // 60)} minutes {int(seconds % 60)} seconds"


def wait_for(logs, kql, what, give_up, started):
    """Ask the workspace until a row answers, or the time runs out. The first row, or nothing."""
    while True:
        rows = estate.query(logs, kql, "PT2H")
        if rows:
            print(f"{what} after {waited(time.monotonic() - started)}.")
            return rows[0]
        if time.monotonic() + EVERY > give_up:
            return None
        time.sleep(EVERY)


def prove_alerts(chosen, names, logs, marked=None):
    marked = marked or mark()
    body = alert(marked)
    if chosen.sender == "hand":
        print("Post this where Splunk runs, with the webhook's address in place of ADDRESS (`ldo-siem webhook show` prints it):\n")
        print("  " + post_script("ADDRESS", body) + "\n")
    else:
        address = webhook.address(names)
        if chosen.sender == "test-server":
            code, complained = estate.on_server(names, post_script(address, body))
            if not code.startswith("2"):
                raise SystemExit(f"The test server posted the alert and the webhook did not take it: HTTP {code or 'nothing'}. {complained}".rstrip())
        else:
            post_from_here(address, body)
        print(f"Posted the alert {marked}.")
    started = time.monotonic()
    give_up = started + chosen.wait * 60
    print(f"Waiting up to {chosen.wait} minutes for it in SplunkAlerts_CL.")
    if not wait_for(logs, f'SplunkAlerts_CL | where SearchName contains "{marked}" | project TimeGenerated, RunId', "It is in SplunkAlerts_CL", give_up, started):
        print("It has not arrived. `ldo-siem status` says how the Logic App's runs went, and what a rule refused.", file=sys.stderr)
        return 1
    # The incident has the whole wait to itself: a new workspace can take most of one to write its first row.
    incident = wait_for(logs, INCIDENT.format(mark=marked), "Microsoft Sentinel raised an incident for it", time.monotonic() + chosen.wait * 60, started)
    if not incident:
        if estate.query(logs, RAISED.format(mark=marked), "PT2H"):
            print(f"The rule raised an alert for it, and no incident is in SecurityIncident yet. Look for {marked} among the incidents.", file=sys.stderr)
        else:
            print("The alert was written, and the rule Splunk alert in Microsoft Sentinel has raised nothing for it yet.", file=sys.stderr)
        return 1
    print(f"Incident {incident['IncidentNumber']} is the proof. Close it in Microsoft Sentinel.")
    return 0


def prove_events(chosen, names, logs):
    marked = mark()
    folder = estate.setting(chosen.workspace, "splunk_events_folder") or EVENTS_FOLDER
    script = write_script(folder, marked, event(marked, names.server if chosen.sender == "test-server" else "ldo-siem"))
    if chosen.sender == "hand":
        print("Run this on the Splunk server, as root or as Splunk's user:\n")
        print("\n".join("  " + line for line in script.splitlines()) + "\n")
    else:
        printed, complained = estate.on_server(names, script)
        if "written" not in printed:
            raise SystemExit(f"The test server {names.server} did not write the event. {complained}".rstrip())
        print(f"Wrote the event {marked} on {names.server}.")
    started = time.monotonic()
    print(f"Waiting up to {chosen.wait} minutes for it in SplunkEvents_CL.")
    row = wait_for(
        logs, f'SplunkEvents_CL | where Event contains "{marked}" | project TimeGenerated, Computer',
        "It is in SplunkEvents_CL", started + chosen.wait * 60, started,
    )
    if not row:
        print("It has not arrived. On the server, see whether Azure Monitor Agent or Vector is running and can reach Azure.", file=sys.stderr)
        return 1
    print(f"{row['Computer']} sent it. Nothing is left to tidy up: the server clears the file out itself.")
    return 0


def search_script(marked, index, seconds, graph, hub):
    """The script that asks Splunk for a mark until it has it from each place it is wanted from: Microsoft Graph, the hub, or both."""
    has = "printf '%s\\n' \"$found\" | grep -q '^{},'"
    enough = " && ".join(has.format(sourcetype) for sourcetype, wanted in ((FROM_GRAPH, graph), (FROM_HUB, hub)) if wanted)
    search = f'search=search index={index} earliest=-4h "{marked}" | stats count by sourcetype'
    return ASK.format(search=shlex.quote(search), seconds=seconds, enough=enough)


def state_script(marked, wanted, owned, seconds):
    """The script that asks Splunk's lookup for an incident's state, until it is the state wanted or the time is up.

    The state is one line: status, closing reason, severity and owner, with a bar between them. What is
    wanted is the first three, and whether an owner has to be there as well.
    """
    state = 'coalesce(status, "")."|".coalesce(classification, "")."|".coalesce(severity, "")."|".coalesce(owner, "")'
    search = f'search=| inputlookup {LOOKUP} where title="*{marked}*" | eval state={state} | table state'
    line = "^" + "|".join(wanted) + "|" + ("..*$" if owned else "$")
    return ASK.format(search=shlex.quote(search), seconds=seconds, enough=f"printf '%s\\n' \"$found\" | grep -q -- {shlex.quote(line)}")


def ask_script(marked, wanted):
    """The script that asks, in Splunk, for a change to the incident: the fields given, written over the lookup's row."""
    change = ", ".join(f'{field}="{value}"' for field, value in wanted.items())
    search = f'search=| inputlookup {LOOKUP} where title="*{marked}*" | eval {change} | `siembiosis_incidents_change` | table asked_for'
    return ASK.format(search=shlex.quote(search), seconds=0, enough="true")


def change_script(marked, seconds):
    """The script that asks Splunk how far its last change to the incident has got, until it has ended or the time is up."""
    search = f'search=| inputlookup {CHANGES} where title="*{marked}*" | sort 0 - asked | head 1 | table state'
    return ASK.format(search=shlex.quote(search), seconds=seconds, enough="case \"$found\" in waiting|sent|'') false;; esac")


def prove_all(chosen, names, logs):
    """Send an event and an alert from the test server, and find the incident the alert becomes back in Splunk."""
    if chosen.sender != "test-server":
        raise SystemExit("`prove all` looks inside Splunk, so it needs the server 02-splunk builds: leave --from out, or say test-server.")
    if terraform.direction(chosen.workspace) != "both" or not terraform.with_server(chosen.workspace):
        raise SystemExit("`prove all` sends an alert out and looks for its incident back in, so it needs both directions and test_server_enabled.")
    marked = mark()
    ended = prove_events(chosen, names, logs)
    if prove_alerts(chosen, names, logs, marked):
        return 1
    tables = json.loads(estate.setting(chosen.workspace, "sentinel_tables") or "[]")
    hub = "SecurityIncident" in tables
    graph = BY_SENTINEL not in {row.get("ProviderName") for row in estate.query(logs, INCIDENT.format(mark=marked), "PT2H")}
    found, complained = {}, ""
    if graph or hub:
        print(f"Waiting up to {chosen.wait} minutes for the incident in Splunk.")
        index = estate.setting(chosen.workspace, "splunk_index") or "main"
        printed, complained = estate.on_server(names, search_script(marked, index, chosen.wait * 60, graph, hub))
        found = dict(line.split(",", 1) for line in printed.splitlines() if "," in line)
    if not graph:
        # Nothing to wait for: Graph will never hold it, however long Splunk is asked.
        print(
            "Microsoft Sentinel made the incident itself, so this workspace is not connected to the Defender portal, and Microsoft Graph does not hold its incidents. "
            "Connect it in the Defender portal, under Settings, Microsoft Sentinel, Workspaces, for Splunk to have them from Graph.",
            file=sys.stderr,
        )
        ended = 1
    elif FROM_GRAPH in found:
        print(f"Splunk has it from Microsoft Graph, as {FROM_GRAPH}.")
    else:
        print(f"Splunk does not have it from Microsoft Graph, where Defender put it. `ldo-siem status` says whether Splunk signs in there. {complained}".rstrip(), file=sys.stderr)
        ended = 1
    if not hub:
        print("SecurityIncident is not among sentinel_tables, so it is not looked for from Sentinel's hub.")
    elif FROM_HUB in found:
        print(f"Splunk has it from Sentinel's hub, as {FROM_HUB}.")
    else:
        print("Splunk does not have it from Sentinel's hub. `ldo-siem status` says whether the hub is read.", file=sys.stderr)
        ended = 1
    if not ended:
        print("Every route a mark can travel carried it. Raw Defender events are Defender's to send: `ldo-siem status` says whether they arrive.")
    return ended


def me():
    """Who is signed in to the Azure CLI, to give an incident to. Nobody, where that is not a person."""
    try:
        return estate.az("ad", "signed-in-user", "show", "--query", "{id: id, names: [userPrincipalName, mail]}")
    except estate.Refused:
        return None


def in_step(names, marked, wanted, owned, wait):
    """Wait for Splunk's lookup to hold an incident as wanted: its status, closing reason and severity,
    and an owner where one is owed. The owner it holds, which may be nobody, or None when it never got there."""
    started = time.monotonic()
    printed, complained = estate.on_server(names, state_script(marked, wanted, owned, wait * 60))
    held = [line.split("|") for line in printed.splitlines() if line.count("|") == 3]
    for *state, owner in held:
        if tuple(state) == wanted and (owner or not owned):
            print(f"Splunk holds it as {', '.join(part for part in wanted if part)} after {waited(time.monotonic() - started)}.")
            return owner
    print(
        (f"Splunk's lookup holds it as {', '.join(part or 'nothing' for part in held[0])}, which is not what Microsoft Sentinel says." if held else f"Splunk's lookup {LOOKUP} does not hold it.")
        + f" The search SIEMbiosis: keep incidents in step, in the app {LOOKUP}, is what writes it. {complained}".rstrip(),
        file=sys.stderr,
    )
    return None


def prove_sync(chosen, names, logs):
    """Raise an incident in Microsoft Sentinel, change it there, and find each state in Splunk's lookup."""
    if chosen.sender != "test-server":
        raise SystemExit("`prove sync` looks inside Splunk, so it needs the server 02-splunk builds: leave --from out, or say test-server.")
    if terraform.direction(chosen.workspace) == "push" or not terraform.with_server(chosen.workspace):
        raise SystemExit("`prove sync` changes an incident in Microsoft Sentinel and looks for its state in Splunk, so it needs 03-to-splunk and test_server_enabled.")
    if "SecurityIncident" not in json.loads(estate.setting(chosen.workspace, "sentinel_tables") or "[]"):
        raise SystemExit("Splunk learns an incident's state from the table SecurityIncident, which is not among sentinel_tables. Add it, and apply 03-to-splunk and 06-splunk-addons.")
    marked = mark()
    address = (
        f"{AZURE}/subscriptions/{estate.subscription()}/resourceGroups/{names.platform_group}/providers/Microsoft.OperationalInsights"
        f"/workspaces/{names.workspace_name}/providers/Microsoft.SecurityInsights/incidents/{uuid.uuid4()}?api-version={INCIDENTS}"
    )
    first = {
        "title": f"SIEMbiosis proof {marked}",
        "description": "Raised by `ldo-siem prove sync` to show that Splunk follows what Microsoft Sentinel says of an incident. It closes it too.",
        "severity": "Informational",
        "status": "New",
    }
    raised = estate.az("rest", "--method", "put", "--url", address, "--body", json.dumps({"properties": first}))
    print(f"Raised incident {raised['properties']['incidentNumber']} in Microsoft Sentinel, as New and Informational.")
    print(f"Waiting up to {chosen.wait} minutes for it in Splunk's lookup {LOOKUP}.")
    if in_step(names, marked, ("New", "", "Informational"), False, chosen.wait) is None:
        return 1
    owner = me()
    second = {**first, "severity": "Low", "status": "Closed", "classification": "BenignPositive", "classificationReason": "SuspiciousButExpected", "classificationComment": "Closed by `ldo-siem prove sync`."}
    if owner:
        second["owner"] = {"objectId": owner["id"]}
    estate.az("rest", "--method", "put", "--url", address, "--body", json.dumps({"etag": raised.get("etag"), "properties": second}))
    print("Closed it in Microsoft Sentinel as a benign positive, made it Low" + (", and gave it to you." if owner else "."))
    print(f"Waiting up to {chosen.wait} minutes for Splunk to say the same.")
    theirs = in_step(names, marked, ("Closed", "BenignPositive", "Low"), bool(owner), chosen.wait)
    if theirs is None:
        return 1
    if owner:
        if theirs.lower() not in {name.lower() for name in owner["names"] if name}:
            print("Splunk holds an owner for it who is not you, as Microsoft Sentinel names you.", file=sys.stderr)
            return 1
        print("Its owner in Splunk is you.")
    if not terraform.sends_back(chosen.workspace):
        print("Splunk follows Microsoft Sentinel: status, closing reason, severity and owner. The incident is closed, and nothing is left to tidy up.")
        return 0
    print("Splunk follows Microsoft Sentinel: status, closing reason, severity and owner. sync_back is on, so now the way back.")
    return prove_back(chosen, names, address, marked, bool(owner))


def says(address):
    """The incident as Microsoft Sentinel has it now, and the two things of it the way back changes."""
    incident = estate.az("rest", "--method", "get", "--url", address)
    return incident, (incident["properties"]["status"], incident["properties"]["severity"])


def change(address, **wanted):
    """Change the incident in Microsoft Sentinel, as somebody working there would."""
    incident, _ = says(address)
    estate.az("rest", "--method", "put", "--url", address, "--body", json.dumps({"etag": incident.get("etag"), "properties": {**incident["properties"], **wanted}}))


def ask(names, marked, **wanted):
    """Ask for a change in Splunk. Whether Splunk kept it to send."""
    answered, complained = estate.on_server(names, ask_script(marked, wanted))
    if answered.startswith("The change."):
        return True
    print(f"Splunk did not keep the change: {answered or 'the macro siembiosis_incidents_change answered nothing'}. {complained}".rstrip(), file=sys.stderr)
    return False


def prove_back(chosen, names, address, marked, owned):
    """Ask for a change in Splunk and find it in Microsoft Sentinel, then show that Sentinel's own change stands."""
    if not ask(names, marked, status="Active", severity="Medium"):
        return 1
    print(f"Asked Splunk to reopen it as Medium. Waiting up to {chosen.wait} minutes for Microsoft Sentinel to say so.")
    started = time.monotonic()
    while says(address)[1] != ("Active", "Medium"):
        if time.monotonic() + EVERY > started + chosen.wait * 60:
            print(
                "Microsoft Sentinel does not say so. The search SIEMbiosis: send changes to Microsoft Sentinel is what sends a change, and\n"
                f"the run history of {names.incidents_logic_app} says what became of one that arrived.",
                file=sys.stderr,
            )
            return 1
        time.sleep(EVERY)
    print(f"Microsoft Sentinel says Active and Medium after {waited(time.monotonic() - started)}. Waiting for Splunk's lookup to hear it back.")
    if in_step(names, marked, ("Active", "", "Medium"), owned, chosen.wait) is None:
        return 1

    # Two changes at once. Sentinel's is made first, and Splunk's is asked for before Splunk has heard of it.
    change(address, severity="High")
    if not ask(names, marked, status="Closed", classification="FalsePositive", classification_reason="InaccurateData"):
        return 1
    print(f"Made it High in Microsoft Sentinel, and asked Splunk, which has not heard yet, to close it. Waiting up to {chosen.wait} minutes for Splunk to drop its change.")
    started = time.monotonic()
    ended, complained = estate.on_server(names, change_script(marked, chosen.wait * 60))
    _, sentinel = says(address)
    if (ended, sentinel) != ("overtaken", ("Active", "High")):
        print(
            f"Splunk's change ended as {ended or 'nothing'}, and Microsoft Sentinel says {' and '.join(sentinel)}. What was wanted is overtaken, with Sentinel\n"
            f"still at Active and High. A change that ended as done was asked for after Splunk had heard: run it again. {complained}".rstrip(),
            file=sys.stderr,
        )
        return 1
    print(f"Splunk dropped its change as overtaken after {waited(time.monotonic() - started)}, and Microsoft Sentinel still says Active and High.")
    change(address, status="Closed", classification="BenignPositive", classificationReason="SuspiciousButExpected", classificationComment="Closed by `ldo-siem prove sync`.")
    print("Both ways: a change made in Splunk is made in Microsoft Sentinel, and Sentinel's own change stands where the two meet. The incident is closed, and nothing is left to tidy up.")
    return 0


# How long the function is tried again. A new identity in Microsoft Entra ID, and its right to send to
# the rule, can each take a few minutes to be known everywhere.
SETTLES = 600


def aws_trail_marked(names, marked):
    """One call to AWS that carries the mark, for CloudTrail to record."""
    aws.cli("sts", "get-caller-identity", "--region", names.aws_region, marked=marked)
    print(f"Made one call to AWS marked {marked}.")


def aws_finding_handed(names, marked):
    """Hands the function a finding that carries the mark, and again while the function complains, since
    Microsoft takes a few minutes to know a new identity. Whether the function sent it."""
    started = time.monotonic()
    complained, told = aws.handed(names, aws.finding(marked, names.aws_region)), False
    while complained and time.monotonic() + EVERY < started + SETTLES:
        if not told:
            print(f"The function could not send it yet: {complained}\nTrying again for up to {SETTLES // 60} minutes, since a new identity takes a while to be known.")
            told = True
        time.sleep(EVERY)
        complained = aws.handed(names, aws.finding(marked, names.aws_region))
    if complained:
        print(f"The function {names.aws_function} could not send the finding: {complained}", file=sys.stderr)
        return False
    print(f"The function sent the finding {marked}.")
    return True


def wait_for_each(logs, wanted, give_up, started):
    """Ask the workspace for several rows, each by its own query, until every one has answered or the
    time runs out. The first row of each that answered, by the name it was asked under."""
    found = {}
    while True:
        for name, (kql, what) in wanted.items():
            rows = [] if name in found else estate.query(logs, kql, "PT2H")
            if rows:
                print(f"{what} after {waited(time.monotonic() - started)}.")
                found[name] = rows[0]
        if len(found) == len(wanted) or time.monotonic() + EVERY > give_up:
            return found
        time.sleep(EVERY)


def prove_aws(chosen, names, logs):
    """Each route this environment has from AWS. Both are sent before either is waited for, so AWS is
    asked only at the start, the wait is one wait, and a route that fails does not hide the other."""
    method = terraform.aws_method(chosen.workspace)
    if not method:
        raise SystemExit("aws_method is not set, so AWS is not a source here. `ldo-siem set aws_method both`, then `ldo-siem apply aws-to-sentinel`.")
    if not aws.there():
        raise SystemExit("`prove aws` makes its marked call, and hands the function its finding, with the AWS CLI, which is not on this machine.")
    if not aws.signed_in():
        raise SystemExit("This machine is not signed in to AWS: `aws login`, or set AWS_PROFILE.")
    marked, started, wanted, awaited, ended = mark(), time.monotonic(), {}, [], 0
    if method in ("both", "pull"):
        aws_trail_marked(names, marked)
        wanted["pull"] = (aws.TRAIL.format(mark=marked), "It is in AWSCloudTrail")
        awaited.append("CloudTrail's record of it in AWSCloudTrail")
    if method in ("both", "push"):
        if aws_finding_handed(names, marked):
            wanted["push"] = (aws.FINDINGS.format(mark=marked), "It is in AWSGuardDuty")
            awaited.append("the finding in AWSGuardDuty")
        else:
            ended = 1
    found = {}
    if wanted:
        print(f"Waiting up to {chosen.wait} minutes for {', and for '.join(awaited)}.")
        found = wait_for_each(logs, wanted, time.monotonic() + chosen.wait * 60, started)
    if "pull" in found:
        print(f"The pull route carries: CloudTrail recorded {found['pull']['EventName']}, and Microsoft Sentinel fetched the log file.")
    elif "pull" in wanted:
        print(
            "CloudTrail's record has not arrived. CloudTrail writes a log file some five minutes after a call, and up to fifteen.\n"
            f"In AWS, see whether the queue {names.aws_queue} holds messages nobody reads. In Microsoft Sentinel, the connector's page says what it could not do.",
            file=sys.stderr,
        )
        ended = 1
    if "push" in found:
        print("The push route carries: the function signed in to Microsoft with a token from AWS, and the rule wrote the row.")
    elif "push" in wanted:
        print("The finding has not arrived. The table DCRLogErrors in the workspace holds what the rule refused, and why.", file=sys.stderr)
        ended = 1
    return ended


ROUTES = {"alerts": prove_alerts, "events": prove_events, "all": prove_all, "sync": prove_sync, "aws": prove_aws}

# Who sends, where nobody says. `aws` is always sent from here, with the AWS CLI.
SENDERS = {"alerts": "here", "events": "hand", "all": "test-server", "sync": "test-server", "aws": "here"}
# How long each step waits, in minutes, where nobody says.
WAITS = {"aws": 30}


def prove(chosen):
    names = estate.Names(chosen.workspace)
    chosen.sender = chosen.sender or SENDERS[chosen.route]
    chosen.wait = chosen.wait or WAITS.get(chosen.route, 15)
    if (chosen.route, chosen.sender) == ("events", "here"):
        raise SystemExit("An event is a line in a folder on the Splunk server, so it cannot be sent from here. Use `--from test-server` or `--from hand`.")
    return ROUTES[chosen.route](chosen, names, estate.workspace_id(names))


def register(commands, shared):
    one = commands.add_parser(
        "prove", parents=[shared], help="send something marked through a route, and wait for it at the other end",
        description=__doc__.partition("\n\n")[2], formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    one.add_argument("route", choices=sorted(ROUTES), help="alerts, from Splunk's webhook to an incident, events, from Splunk's folder to the table, all, which also finds the incident back in Splunk, sync, which changes an incident in Sentinel and finds its new state in Splunk, or aws, which sends something marked through each route from AWS")
    one.add_argument("--from", dest="sender", choices=("here", "test-server", "hand"), help="who sends it. An alert goes from here unless you say, an event by hand, and all from the test server")
    one.add_argument("--wait", type=int, default=None, metavar="MINUTES", help="how long to wait at each step, which is 15 minutes unless you say, and 30 for aws. A workspace that is new takes longer over its first rows")
    one.set_defaults(run=prove)
