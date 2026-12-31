"""Say whether each of the five routes still carries data, and what was found.

    ldo-siem status
    ldo-siem status --json

It asks Azure what 05-observability's alerts ask, on demand and without that stack: whether Splunk
reads the event hubs and whether anything reaches them, when each Splunk server last sent an event, when
Splunk last signed in, what a data collection rule refused, how the Logic App's runs went, and how long
each certificate has left. It ends with 1 when something needs a look, so a schedule can run it.

    ok        it works, and here is the sign of it
    LOOK      it has stopped, or is about to
    quiet     nothing has used it lately, which may be as it should be
    off       the part of the estate it needs is not there
    unknown   Azure could not be asked, or does not keep what would say
"""

import argparse
import datetime
import json
import re

from ldo_siem import certificate, estate, terraform, webhook

OK, LOOK, QUIET, OFF, UNKNOWN = "ok", "LOOK", "quiet", "off", "unknown"

# How long each thing may be quiet, in hours, and how many days before a certificate expires to say so.
# They are 05-observability's variables, so a setting kept for that stack is used here as well.
LIMITS = {"hubs_quiet_hours": 6, "events_quiet_hours": 6, "sign_in_quiet_hours": 30, "certificate_expiry_warning_days": 30}

HUBS = {"evh-sentinel": "Sentinel tables to Splunk", "evh-defender": "Raw Defender events to Splunk"}

SIGN_INS = """union isfuzzy=true
    (datatable (TimeGenerated: datetime, SignedInAs: string, Resource: string, Result: string) []),
    (AADServicePrincipalSignInLogs | project TimeGenerated, SignedInAs = ServicePrincipalName, Resource = ResourceDisplayName, Result = tostring(ResultType))
| where SignedInAs =~ "{app}"
| summarize LastSignIn = maxif(TimeGenerated, Result == "0"), Refused = countif(Result != "0" and TimeGenerated > ago(1h)) by Resource"""

EVENTS = "SplunkEvents_CL | summarize LastArrived = max(ingestion_time()), Events = count() by Computer"

ALERTS = "SplunkAlerts_CL | summarize LastAlert = max(TimeGenerated), Alerts = count()"

REFUSED = """union isfuzzy=true
    (datatable (TimeGenerated: datetime, Rule: string, Message: string) []),
    (DCRLogErrors | project TimeGenerated, Rule = tostring(split(_ResourceId, "/")[-1]), Message)
| where Rule in~ ("{alerts_rule}", "{events_rule}")
| summarize Refused = count(), Message = take_any(Message) by Rule"""


def moment(text):
    """A time as Azure writes one, to the second. Empty when there is none."""
    found = re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", text or "")
    return datetime.datetime.strptime(found.group(), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc) if found else None


def ago(when, now):
    """How long ago, in the largest unit that fits."""
    minutes = max(int((now - when).total_seconds() // 60), 0)
    if minutes < 120:
        return f"{minutes} minutes ago"
    return f"{minutes // 60} hours ago" if minutes < 48 * 60 else f"{minutes // 1440} days ago"


def first_line(refused):
    """What Azure said, short enough for a table."""
    return (str(refused).strip().removeprefix("ERROR: ").splitlines() or ["no reason given"])[0][:160]


class Estate:
    """What is asked of Azure once and used by more than one line."""

    def __init__(self, workspace, now=None):
        self.workspace = workspace
        self.names = estate.Names(workspace)
        self.now = now or datetime.datetime.now(datetime.timezone.utc)
        self.settings = estate.read_settings(workspace)
        self._logs = None

    def limit(self, name):
        return int(estate.setting(self.workspace, name) or LIMITS[name])

    def query(self, kql, timespan="P2D"):
        """Rows from the Sentinel workspace. The first failure is remembered, and said once for each line."""
        if self._logs is None:
            try:
                self._logs = estate.workspace_id(self.names)
            except estate.Refused as refused:
                self._logs = refused
        if isinstance(self._logs, estate.Refused):
            raise self._logs
        return estate.query(self._logs, kql, timespan)


def incidents(found):
    """Splunk reads incidents from Microsoft Graph, and its sign-ins there are the only trace it leaves."""
    quiet_for = found.limit("sign_in_quiet_hours")
    rows = found.query(SIGN_INS.format(app=found.names.app))
    if not rows:
        return UNKNOWN, f"No sign-in by {found.names.app} is in the workspace from the last two days. Microsoft Entra ID's sign-in logs may not be sent there"
    graph = [row for row in rows if (row["Resource"] or "").lower() == "microsoft graph"]
    if not graph:
        others = ", ".join(sorted(row["Resource"] or "an unnamed service" for row in rows))
        return QUIET, f"Splunk has not signed in to Microsoft Graph in two days, though it has to {others}"
    last = max((moment(row["LastSignIn"]) for row in graph if row["LastSignIn"]), default=None)
    refused = sum(row["Refused"] or 0 for row in graph)
    if refused:
        return LOOK, f"Microsoft Entra ID refused {refused} sign-ins to Microsoft Graph in the last hour"
    if not last or (found.now - last) > datetime.timedelta(hours=quiet_for):
        return LOOK, f"Splunk last signed in to Microsoft Graph {ago(last, found.now) if last else 'more than two days ago'}"
    return OK, f"Splunk signed in to Microsoft Graph {ago(last, found.now)}"


def hubs(found):
    """A line for each hub: what arrived, and what was read. The namespace counts both for each hub.

    Like the alerts, it looks back two days, so that a hub nothing has ever been sent to is quiet and
    one that has stopped needs a look.
    """
    quiet_for = found.limit("hubs_quiet_hours")
    names = found.names
    subscription = estate.subscription()
    namespace = names.namespace(subscription)
    try:
        there = set(estate.az("eventhubs", "eventhub", "list", "--resource-group", names.to_splunk_group, "--namespace-name", namespace, "--query", "[].name"))
    except estate.Refused as refused:
        if estate.absent(refused):
            return [(route, OFF, f"There is no namespace {namespace}: 03-to-splunk is not applied") for route in HUBS.values()]
        raise
    answer = estate.az(
        "monitor", "metrics", "list",
        "--resource", f"/subscriptions/{subscription}/resourceGroups/{names.to_splunk_group}/providers/Microsoft.EventHub/namespaces/{namespace}",
        "--metrics", "IncomingMessages", "OutgoingMessages", "--dimension", "EntityName",
        "--aggregation", "Total", "--interval", "1h", "--offset", "2d",
    )
    lately, earlier = {}, {}
    since = found.now - datetime.timedelta(hours=quiet_for)
    for metric in answer.get("value", []):
        for series in metric.get("timeseries", []):
            hub = next((one["value"] for one in series.get("metadatavalues", []) if one["name"]["value"].lower() == "entityname"), "").lower()
            for point in series.get("data", []):
                when = moment(point.get("timeStamp"))
                counted = lately if when is None or when >= since else earlier
                counted[hub, metric["name"]["value"]] = counted.get((hub, metric["name"]["value"]), 0) + (point.get("total") or 0)
    lines = []
    for hub, route in HUBS.items():
        arrived, read = int(lately.get((hub, "IncomingMessages"), 0)), int(lately.get((hub, "OutgoingMessages"), 0))
        before = int(earlier.get((hub, "IncomingMessages"), 0))
        if hub not in there:
            lines.append((route, OFF, f"There is no hub {hub}" + (": no table is sent" if hub == "evh-sentinel" else "")))
        elif not arrived and before:
            lines.append((route, LOOK, f"{hub}: nothing has arrived for {quiet_for} hours, and {before:,} did in the two days before"))
        elif not arrived:
            lines.append((route, QUIET, f"{hub}: nothing has arrived in two days"))
        elif not read:
            lines.append((route, LOOK, f"{hub}: {arrived:,} arrived in the last {quiet_for} hours and none was read"))
        else:
            lines.append((route, OK, f"{hub}: {arrived:,} arrived and {read:,} were read in the last {quiet_for} hours"))
    return lines


def runs_of(found, purpose="alerts"):
    """A Logic App's runs in the last day, how many of them failed, and how to say how many there were.
    Nothing at all where the Logic App is not there."""
    since = (found.now - datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        answer = estate.az(
            "rest", "--method", "get", "--url", f"{webhook.workflow(found.names, purpose)}/runs",
            "--url-parameters", f"api-version={webhook.VERSION}", "$top=250", f"$filter=startTime ge {since}",
        )
    except estate.Refused as refused:
        if estate.absent(refused):
            return None
        raise
    # Azure gives the newest 250 and a link to the rest. That is enough to say whether runs fail.
    runs = answer.get("value", [])
    counted = f"the latest {len(runs)}" if answer.get("nextLink") else f"{len(runs)}"
    return runs, [run for run in runs if run["properties"]["status"] in ("Failed", "TimedOut", "Aborted")], counted


def alerts(found):
    """Splunk's alerts: how the Logic App's runs went in the last day, and when an alert last arrived."""
    ran = runs_of(found)
    if ran is None:
        return OFF, f"There is no Logic App {found.names.logic_app}: 04-to-sentinel is not applied"
    _, failed, counted = ran
    if failed:
        return LOOK, f"{len(failed)} of the Logic App's {counted} runs in the last day did not finish: resubmit them from its run history"
    (row,) = found.query(ALERTS, "P30D") or [{"LastAlert": None, "Alerts": 0}]
    last = moment(row["LastAlert"])
    if not last:
        return QUIET, "No alert has arrived in 30 days. `ldo-siem prove alerts` sends one through"
    return OK, f"The last alert arrived {ago(last, found.now)}, and none of {counted} runs in the last day failed"


def changes(found):
    """Changes to incidents that somebody asked for in Splunk: how the second Logic App's runs went in the last day."""
    if not terraform.sends_back(found.workspace):
        return OFF, "sync_back is not true: Microsoft Sentinel leads, and no change comes back from Splunk"
    ran = runs_of(found, "incidents")
    if ran is None:
        return OFF, f"There is no Logic App {found.names.incidents_logic_app}: 04-to-sentinel is not applied with sync_back"
    runs, failed, counted = ran
    if failed:
        return LOOK, f"{len(failed)} of the Logic App's {counted} runs in the last day failed: its run history says why, and Splunk sends a change three times"
    if not runs:
        return QUIET, "No change has come from Splunk in the last day"
    stood = sum(run["properties"]["status"] == "Cancelled" for run in runs)
    return OK, f"None of {counted} runs in the last day failed" + (f", and in {stood} Sentinel's own change stood" if stood else "")


def events(found):
    """Splunk's events: when each server last sent one."""
    quiet_for = found.limit("events_quiet_hours")
    rows = found.query(EVENTS)
    if not rows:
        return QUIET, "No event has arrived in two days. `ldo-siem prove events` sends one through"
    stopped = [row for row in rows if found.now - moment(row["LastArrived"]) > datetime.timedelta(hours=quiet_for)]
    if stopped:
        return LOOK, "; ".join(f"{row['Computer']} last sent {ago(moment(row['LastArrived']), found.now)}" for row in stopped)
    return OK, "; ".join(f"{row['Computer']} sent {ago(moment(row['LastArrived']), found.now)}" for row in sorted(rows, key=lambda row: row["Computer"]))


def refused(found):
    """Rows a data collection rule dropped in the last day."""
    rows = found.query(REFUSED.format(alerts_rule=found.names.alerts_rule, events_rule=found.names.events_rule), "P1D")
    if not rows:
        return OK, "No rule refused a row in the last day"
    return LOOK, "; ".join(f"{row['Rule']} refused {row['Refused']}: {' '.join((row['Message'] or '').split())[:120]}" for row in rows)


def certificates(found):
    """The certificates kept for Splunk: how long each has, and whether Microsoft holds it."""
    kept = certificate.kept(found.settings)
    if not kept:
        return OFF, "No certificate is kept. `ldo-siem certificate rotate` keeps one"
    warn = found.limit("certificate_expiry_warning_days")
    there = certificate.registered(found.names)
    state, said = OK, []
    for pem in kept.values():
        left, thumbprint = certificate.days_left(pem, found.now), certificate.thumbprint(pem)
        text = f"{thumbprint[:8]} has {int(left)} days left" if left >= 0 else f"{thumbprint[:8]} expired {int(-left)} days ago"
        if there is not None and thumbprint not in there:
            text += f", and is not on {found.names.app}"
        if left <= warn or (there is not None and thumbprint not in there):
            state = LOOK
        said.append(text)
    return state, "; ".join(said)


# Each line, and what works it out. A check that gives several lines names its own.
CHECKS = (
    ("Splunk alerts to Sentinel", alerts),
    ("Splunk events to Sentinel", events),
    ("Incident changes to Sentinel", changes),
    ("Rows Azure refused", refused),
    (None, hubs),
    ("Incidents to Splunk", incidents),
    ("Splunk's certificates", certificates),
)


# The checks a direction leaves nothing to find for: pull takes nothing to Sentinel, and push nothing to Splunk.
LEFT_OUT = {"both": (), "pull": (alerts, events), "push": (incidents, hubs, certificates)}


def gather(workspace, now=None):
    """Every line: what it is about, its state, and what was found."""
    found = Estate(workspace, now)
    way = terraform.direction(workspace)
    lines = []
    for about, check in CHECKS:
        try:
            if check in LEFT_OUT[way]:
                raise estate.Missing(f"direction is {way}, which leaves this route out")
            answer = check(found)
        except estate.Refused as said:
            state = OFF if isinstance(said, estate.Missing) else UNKNOWN
            answer = [(route, state, first_line(said)) for route in HUBS.values()] if about is None else (state, first_line(said))
        lines += answer if about is None else [(about, *answer)]
    return lines


def table(lines):
    wide = max(len(about) for about, _, _ in lines)
    return "\n".join(f"{about:<{wide}}  {state:<7}  {said}" for about, state, said in lines)


def status(chosen):
    lines = gather(chosen.workspace)
    if chosen.json:
        print(json.dumps([{"route": about, "state": state, "found": said} for about, state, said in lines], indent=2))
    else:
        print(table(lines))
    return 1 if any(state == LOOK for _, state, _ in lines) else 0


def register(commands, shared):
    one = commands.add_parser(
        "status", parents=[shared], help="say whether each route still carries data, and what was found",
        description=__doc__.partition("\n\n")[2], formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    one.add_argument("--json", action="store_true", help="print the lines as JSON, for a program to read")
    one.set_defaults(run=status)
