"""Read an event hub the way Splunk would, and say what is in it.

    ldo-siem hub read
    ldo-siem hub read evh-sentinel --look-for siembiosis-1234

It shows whether events reach the hub before Splunk has anything to do with it: how many records came
from each table, how long they took, and how many hold the text you look for. --shape prints one
record of each table with every value replaced by its type, which is safe to share.

With nothing else said it reads evh-defender in the namespace 03-to-splunk made, which is found by name.
It signs in with your Azure CLI session, or with --tenant, --client and --certificate as the app
registration Splunk uses. Either needs Azure Event Hubs Data Receiver on the hub.

This is the one command that needs more than the standard library:

    python3 -m pip install azure-eventhub azure-identity
"""

import collections
import datetime
import json
import threading

from ldo_siem import estate


def records(body):
    """The records in one message. Defender and Azure Monitor both send {"records": [...]}."""
    message = json.loads(body)
    return message["records"] if isinstance(message, dict) and "records" in message else [message]


def shape(value):
    """The value with everything in it replaced by its type."""
    if isinstance(value, dict):
        return {key: shape(item) for key, item in value.items()}
    if isinstance(value, list):
        return [shape(value[0])] if value else []
    return "null" if value is None else type(value).__name__


class Tally:
    """What has been read so far. Partitions are read at once, so a lock guards it."""

    def __init__(self, look_for=None):
        self.look_for = look_for
        self.lock = threading.Lock()
        self.messages = 0
        self.tables = collections.Counter()
        self.matches = collections.Counter()
        self.shapes = {}
        self.delays = []

    def add(self, body, enqueued=None):
        found = records(body)
        with self.lock:
            self.messages += 1
            for record in found:
                table = str(record.get("category") or record.get("Type") or "unknown").removeprefix("AdvancedHunting-")
                self.tables[table] += 1
                self.shapes.setdefault(table, shape(record))
                if self.look_for and self.look_for in json.dumps(record):
                    self.matches[table] += 1
                    happened = (record.get("properties") or {}).get("Timestamp")
                    if happened and enqueued:
                        when = datetime.datetime.fromisoformat(happened.replace("Z", "+00:00"))
                        self.delays.append((enqueued - when).total_seconds())

    def report(self):
        lines = [f"{self.messages} messages, {sum(self.tables.values())} records"]
        lines += [f"  {table}: {count}" for table, count in self.tables.most_common()]
        if self.look_for:
            lines.append(f"{sum(self.matches.values())} records hold {self.look_for!r}")
            lines += [f"  {table}: {count}" for table, count in self.matches.most_common()]
            if self.delays:
                lines.append(f"  from the event to the hub: {min(self.delays):.0f} to {max(self.delays):.0f} seconds")
        return "\n".join(lines)


def read(chosen):
    if len({bool(chosen.tenant), bool(chosen.client), bool(chosen.certificate)}) > 1:
        raise SystemExit("--tenant, --client and --certificate go together")

    # Needed only to read a real hub, so everything else runs without them.
    try:
        from azure.eventhub import EventHubConsumerClient
        from azure.identity import AzureCliCredential, CertificateCredential
    except ImportError as missing:
        raise SystemExit("Reading a hub needs two packages: python3 -m pip install azure-eventhub azure-identity") from missing

    namespace = chosen.namespace or f"{estate.Names(chosen.workspace).namespace(estate.subscription())}.servicebus.windows.net"
    credential = (
        CertificateCredential(chosen.tenant, chosen.client, chosen.certificate) if chosen.certificate else AzureCliCredential()
    )
    tally, problems = Tally(chosen.look_for), []
    client = EventHubConsumerClient(
        fully_qualified_namespace=namespace,
        eventhub_name=chosen.hub,
        consumer_group=chosen.consumer_group,
        credential=credential,
        retry_total=1,
    )
    timer = threading.Timer(chosen.minutes * 60, client.close)
    timer.start()
    try:
        client.receive(
            on_event=lambda _, event: tally.add(event.body_as_str(), event.enqueued_time),
            on_error=lambda _, error: problems.append(f"{type(error).__name__}: {error}"),
            starting_position="@latest" if chosen.new_only else "-1",
        )
    finally:
        timer.cancel()
        client.close()

    print(tally.report())
    if chosen.shape:
        print(json.dumps(tally.shapes, indent=2, sort_keys=True))
    if problems:
        raise SystemExit("The hub gave an error: " + problems[0])


def register(commands, shared):
    about = commands.add_parser("hub", help="read an event hub the way Splunk would, and say what is in it", description=__doc__.partition("\n\n")[2])
    actions = about.add_subparsers(dest="action", required=True, metavar="<action>")
    one = actions.add_parser("read", parents=[shared], help="count what the hub holds, by table")
    one.add_argument("hub", nargs="?", default="evh-defender", help="evh-defender, which is the default, or evh-sentinel")
    one.add_argument("--namespace", help="such as evhns-example.servicebus.windows.net, for a namespace other than the one 03-to-splunk made")
    one.add_argument("--consumer-group", default="$Default", help="leave Splunk's own to Splunk")
    one.add_argument("--look-for", help="count the records that hold this text")
    one.add_argument("--minutes", type=float, default=1, help="how long to read for")
    one.add_argument("--new-only", action="store_true", help="skip what the hub already holds")
    one.add_argument("--shape", action="store_true", help="print one record of each table with types for values")
    one.add_argument("--tenant")
    one.add_argument("--client")
    one.add_argument("--certificate", help="a PEM file with the certificate and its private key")
    one.set_defaults(run=read)
