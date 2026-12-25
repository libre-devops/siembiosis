#!/usr/bin/env python3
"""Show, set or remove the setting that makes Microsoft Defender XDR stream its events out.

    defender_stream.py show
    defender_stream.py set --name siembiosis --event-hub-namespace-id <id> --event-hub evh-defender
    defender_stream.py set --name siembiosis --storage-account-id <id>
    defender_stream.py remove --name siembiosis

It is the setting on the Defender portal's Streaming API page. Terraform has no resource for it.
Microsoft documents the portal page and not this address, so expect it to change without notice.

Sign in first with az login, as a Security Administrator of the tenant who is also a Contributor on
the Event Hubs namespace or the storage account. Resource ids are printed as names only.
"""

import argparse
import json
import subprocess
import sys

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


def call(method, address, body=None):
    """The answer to one request, made with the Azure CLI's sign-in."""
    command = ["az", "rest", "--only-show-errors", "--method", method, "--url", address, "--resource", AUDIENCE]
    if body is not None:
        command += ["--headers", "Content-Type=application/json", "--body", json.dumps(body)]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    if done.returncode:
        raise SystemExit(f"Defender refused the {method}: {done.stderr.strip()}")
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


def main(arguments):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("show", help="every stream the tenant has")
    remove = actions.add_parser("remove", help="stop a stream")
    put = actions.add_parser("set", help="start a stream, or change it")
    for action in (remove, put):
        action.add_argument("--name", required=True, help="the setting's own name")
    where = put.add_mutually_exclusive_group(required=True)
    where.add_argument("--event-hub-namespace-id", help="resource id of the Event Hubs namespace")
    where.add_argument("--storage-account-id", help="resource id of the storage account")
    put.add_argument("--event-hub", help="the hub in that namespace that takes every table")
    put.add_argument("--tables", nargs="+", default=DEVICE_TABLES, metavar="TABLE", help="hunting tables, such as DeviceProcessEvents")
    chosen = parser.parse_args(arguments)
    if chosen.action == "set" and chosen.event_hub_namespace_id and not chosen.event_hub:
        parser.error("--event-hub is needed with --event-hub-namespace-id: without it Defender makes a hub for each table")

    if chosen.action == "set":
        call("post", ADDRESS, setting(chosen.name, chosen.tables, chosen.event_hub_namespace_id, chosen.event_hub, chosen.storage_account_id))
    elif chosen.action == "remove":
        call("delete", f"{ADDRESS}/{chosen.name}")

    found = call("get", ADDRESS)["value"]
    print("\n".join(describe(one) for one in found) or "Defender streams nothing out of this tenant.")
    kept = chosen.action != "show" and any(one["id"] == chosen.name for one in found)
    if chosen.action == "set" and not kept:
        raise SystemExit(f"Defender took the request, but {chosen.name} is not in its list.")
    if chosen.action == "remove" and kept:
        raise SystemExit(f"Defender took the request, but {chosen.name} is still in its list.")


if __name__ == "__main__":
    main(sys.argv[1:])
