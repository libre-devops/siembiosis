"""Show, set or remove the setting that makes Microsoft Defender XDR stream its events out.

    ldo-siem stream show
    ldo-siem stream set
    ldo-siem stream set --storage-account-id <id>
    ldo-siem stream remove

It is the setting on the Defender portal's Streaming API page. Terraform has no resource for it.
Microsoft documents the portal page and not this address, so expect it to change without notice.

With nothing else said, `set` streams to the hub evh-defender in the namespace 03-to-splunk made, which
is found by name. Sign in first with az login, as a Security Administrator of the tenant who is also a
Contributor on the Event Hubs namespace or the storage account. Resource ids are printed as names only.

Defender keeps a stream after its hub is deleted. `ldo-siem destroy all` and `destroy to-splunk`
therefore stop each stream to the namespace 03-to-splunk made before they destroy it, and say so. A
stream to anywhere else is left alone. Where whoever runs the destroy is no Security Administrator, the
destroy goes on and says that the stream could not be looked at.
"""

import json
import subprocess

from ldo_siem import estate

ADDRESS = "https://api.security.microsoft.com/api/dataExportSettings"
AUDIENCE = "https://api.securitycenter.microsoft.com"

# The hunting tables Defender for Endpoint fills. --tables takes any others Defender can stream.
DEVICE_TABLES = (
    "DeviceEvents",
    "DeviceFileCertificateInfo",
    "DeviceFileEvents",
    "DeviceImageLoadEvents",
    "DeviceInfo",
    "DeviceLogonEvents",
    "DeviceNetworkEvents",
    "DeviceNetworkInfo",
    "DeviceProcessEvents",
    "DeviceRegistryEvents",
)
PREFIX = "AdvancedHunting-"

# The hub 03-to-splunk makes for Defender's stream.
DEFENDER_HUB = "evh-defender"


def call(method, address, body=None):
    """The answer to one request, made with the Azure CLI's sign-in."""
    command = ["az", "rest", "--only-show-errors", "--method", method, "--url", address, "--resource", AUDIENCE]
    if body is not None:
        command += ["--headers", "Content-Type=application/json", "--body", json.dumps(body)]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    if done.returncode:
        raise estate.Refused(f"Defender refused the {method}: {done.stderr.strip()}")
    return json.loads(done.stdout) if done.stdout.strip() else None


def parts(resource_id, kind):
    """The subscription, resource group and name in a resource id of the kind given."""
    pieces = resource_id.strip("/").split("/")
    if len(pieces) != 8 or pieces[0].lower() != "subscriptions" or "/".join(pieces[5:7]).lower() != kind.lower():
        raise SystemExit(f"That is not the resource id of a {kind}.")
    return pieces[1], pieces[3], pieces[7]


def setting(name, tables, namespace_id=None, hub=None, storage_account_id=None):
    """The body Defender takes for a stream of these tables to an event hub or a storage account."""
    body = {
        "id": name,
        "designatedTenantId": None,
        "eventHubProperties": None,
        "storageAccountProperties": None,
        "workspaceProperties": None,
        "logs": [{"category": PREFIX + table, "enabled": True} for table in tables],
    }
    if namespace_id:
        subscription, group, namespace = parts(namespace_id, "Microsoft.EventHub/namespaces")
        body["eventHubProperties"] = {
            "eventHubResourceId": namespace_id,
            "subscriptionId": subscription,
            "resourceGroup": group,
            "namespace": namespace,
            "name": hub,
        }
    else:
        subscription, group, account = parts(storage_account_id, "Microsoft.Storage/storageAccounts")
        body["storageAccountProperties"] = {
            "storageAccountResourceId": storage_account_id,
            "subscriptionId": subscription,
            "resourceGroup": group,
            "name": account,
        }
    return body


def describe(one):
    """One setting in a line, with names in place of resource ids."""
    hub, storage, workspace = (one.get(key) or {} for key in ("eventHubProperties", "storageAccountProperties", "workspaceProperties"))
    if hub:
        target = f"event hub {hub.get('name') or '(one for each table)'} in {hub.get('eventHubResourceId', '').rpartition('/')[2]}"
    elif storage:
        target = f"storage account {storage.get('storageAccountResourceId', '').rpartition('/')[2]}"
    else:
        target = f"workspace {workspace.get('workspaceResourceId', '').rpartition('/')[2]}"
    tables = sorted(log["category"].removeprefix(PREFIX) for log in one.get("logs") or [] if log.get("enabled"))
    return f"{one['id']}: {target}, {len(tables)} tables: {', '.join(tables)}"


def let_go(workspace):
    """Stop each stream to the namespace 03-to-splunk made here, and say so. Nothing where there is none.

    Defender keeps the setting after the hub is deleted, and a tenant has room for few. This is asked
    before the stack is destroyed, and a refusal does not stop the destroy: it takes a Security
    Administrator, which whoever destroys the stacks need not be.
    """
    names, subscription = estate.Names(workspace), estate.subscription()
    namespace = names.namespace(subscription)
    place = f"/resourceGroups/{names.to_splunk_group}/providers/Microsoft.EventHub/namespaces/{namespace}".lower()
    try:
        found = call("get", ADDRESS)["value"]
        ours = [one["id"] for one in found if ((one.get("eventHubProperties") or {}).get("eventHubResourceId") or "").lower().endswith(place)]
        for name in ours:
            call("delete", f"{ADDRESS}/{name}")
    except estate.Refused as refused:
        why = (str(refused).splitlines() or [""])[0][:160]
        return (
            f"Defender's streams could not be looked at, so one to {namespace} may be left behind: {why}\n"
            "Defender keeps a stream after its hub is deleted. `ldo-siem stream show` lists them and `ldo-siem stream remove` stops one, as a Security Administrator."
        )
    if not ours:
        return None
    return f"Stopped Defender's stream to {namespace}, which Defender keeps after its hub is deleted: {', '.join(ours)}."


def stream(chosen):
    """Do what was asked, then list the streams and check that the change took."""
    if chosen.action == "set":
        namespace_id, hub = chosen.event_hub_namespace_id, chosen.event_hub
        if namespace_id and not hub:
            raise SystemExit("--event-hub is needed with --event-hub-namespace-id: without it Defender makes a hub for each table")
        if not namespace_id and not chosen.storage_account_id:
            names, subscription = estate.Names(chosen.workspace), estate.subscription()
            namespace_id = f"/subscriptions/{subscription}/resourceGroups/{names.to_splunk_group}/providers/Microsoft.EventHub/namespaces/{names.namespace(subscription)}"
            hub = hub or DEFENDER_HUB
        call("post", ADDRESS, setting(chosen.name, chosen.tables, namespace_id, hub, chosen.storage_account_id))
    elif chosen.action == "remove":
        call("delete", f"{ADDRESS}/{chosen.name}")

    found = call("get", ADDRESS)["value"]
    print("\n".join(describe(one) for one in found) or "Defender streams nothing out of this tenant.")
    kept = chosen.action != "show" and any(one["id"] == chosen.name for one in found)
    if chosen.action == "set" and not kept:
        raise SystemExit(f"Defender took the request, but {chosen.name} is not in its list.")
    if chosen.action == "remove" and kept:
        raise SystemExit(f"Defender took the request, but {chosen.name} is still in its list.")


def register(commands, shared):
    about = commands.add_parser("stream", help="show, set or remove Defender's stream of raw events", description=__doc__.partition("\n\n")[2])
    actions = about.add_subparsers(dest="action", required=True, metavar="<action>")
    actions.add_parser("show", parents=[shared], help="every stream the tenant has").set_defaults(run=stream)
    remove = actions.add_parser("remove", parents=[shared], help="stop a stream")
    put = actions.add_parser("set", parents=[shared], help="start a stream, or change it")
    for action in (remove, put):
        action.add_argument("--name", default="siembiosis", help="the setting's own name, which is siembiosis unless you say otherwise")
        action.set_defaults(run=stream)
    where = put.add_mutually_exclusive_group()
    where.add_argument("--event-hub-namespace-id", help="resource id of an Event Hubs namespace other than the one 03-to-splunk made")
    where.add_argument("--storage-account-id", help="resource id of a storage account, to stream to that instead")
    put.add_argument("--event-hub", help="the hub in that namespace that takes every table")
    put.add_argument("--tables", nargs="+", default=DEVICE_TABLES, metavar="TABLE", help="hunting tables, such as DeviceProcessEvents")
