"""Send something marked through a route, and wait for it at the other end.

    ldo-siem prove alerts
    ldo-siem prove alerts --from test-server
    ldo-siem prove events --from test-server
    ldo-siem prove events --from hand

An alert is posted to the webhook as Splunk would post one, and looked for in SplunkAlerts_CL and then
among Microsoft Sentinel's incidents. An event is one line written to the folder Splunk writes events
to, and looked for in SplunkEvents_CL. Each carries a mark made for that run, so nothing older is
mistaken for it.

    --from here          post the alert from this machine, whose address has to be one the webhook lets call
    --from test-server   have the server 02-splunk builds send it, through Azure's run command
    --from hand          print what to run where Splunk runs, and wait for it to arrive

An alert leaves a real incident in Microsoft Sentinel, of Informational severity, named after the mark.
Close it when you have seen it. The routes into Splunk end in Splunk, where this cannot look:
`ldo-siem status` says whether Splunk reads the hubs, and `ldo-siem hub read` what is in them.
"""

import argparse
import datetime
import json
import sys
import time
import urllib.error
import urllib.request

from ldo_siem import estate, webhook

# How often the workspace is asked, in seconds. A row takes a minute or two to be there to find.
EVERY = 15

EVENTS_FOLDER = "/var/siembiosis/events"

# Either table may not be there yet, in a workspace that has never had an incident. Then the answer is
# no rows, and not a refusal.
INCIDENT = """union isfuzzy=true
    (datatable (TimeGenerated: datetime, IncidentName: string, IncidentNumber: int, Severity: string, Title: string) []),
    (SecurityIncident | project TimeGenerated, IncidentName, IncidentNumber, Severity, Title)
| where Title contains "{mark}"
| summarize arg_max(TimeGenerated, IncidentNumber, Severity) by IncidentName"""

RAISED = """union isfuzzy=true
    (datatable (TimeGenerated: datetime, AlertName: string) []),
    (SecurityAlert | project TimeGenerated, AlertName)
| where AlertName contains "{mark}"
| take 1"""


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


def prove_alerts(chosen, names, logs):
    marked = mark()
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
    incident = wait_for(logs, INCIDENT.format(mark=marked), "Microsoft Sentinel raised an incident for it", give_up, started)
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


ROUTES = {"alerts": prove_alerts, "events": prove_events}


def prove(chosen):
    names = estate.Names(chosen.workspace)
    chosen.sender = chosen.sender or ("here" if chosen.route == "alerts" else "hand")
    if (chosen.route, chosen.sender) == ("events", "here"):
        raise SystemExit("An event is a line in a folder on the Splunk server, so it cannot be sent from here. Use `--from test-server` or `--from hand`.")
    return ROUTES[chosen.route](chosen, names, estate.workspace_id(names))


def register(commands, shared):
    one = commands.add_parser(
        "prove", parents=[shared], help="send something marked through a route, and wait for it at the other end",
        description=__doc__.partition("\n\n")[2], formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    one.add_argument("route", choices=sorted(ROUTES), help="alerts, from Splunk's webhook to an incident, or events, from Splunk's folder to the table")
    one.add_argument("--from", dest="sender", choices=("here", "test-server", "hand"), help="who sends it. An alert goes from here unless you say, and an event by hand")
    one.add_argument("--wait", type=int, default=15, metavar="MINUTES", help="how long to wait for it, which is 15 minutes unless you say")
    one.set_defaults(run=prove)
