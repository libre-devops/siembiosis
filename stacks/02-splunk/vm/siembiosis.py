#!/usr/bin/env python3
"""Fetch what this server needs from private storage and Key Vault, as the VM's managed identity.

    siembiosis splunk     Splunk's add-ons and licence, and the settings its container starts with
    siembiosis defender   the Microsoft Defender onboarding file

/etc/siembiosis/settings.json, which Terraform writes, names the storage account and the vault. No
key or password is kept there. Only the standard library is used, so a plain Ubuntu image runs it.
"""

import json
import os
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ElementTree

SETTINGS = pathlib.Path("/etc/siembiosis/settings.json")
FILES = pathlib.Path("/opt/siembiosis")
SPLUNK_ENVIRONMENT = pathlib.Path("/run/siembiosis/splunk.env")
# The administrator's password and nothing else, for whoever sets Splunk up on this server as root.
SPLUNK_PASSWORD = pathlib.Path("/run/siembiosis/splunk.password")

# Where splunk.service mounts the splunk folder inside the container.
IN_CONTAINER = "/tmp/siembiosis"

IDENTITY = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource="
STORAGE_VERSION = "2023-11-03"
VAULT_VERSION = "7.4"

# A new role assignment takes a few minutes to apply, and until it does the answer is 403.
PATIENCE_SECONDS = 600
PAUSE_SECONDS = 15


def get(url, headers):
    """The body at a URL, asking again while the VM's roles are still being applied."""
    give_up = time.monotonic() + PATIENCE_SECONDS
    while True:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as answer:
                return answer.read()
        except urllib.error.HTTPError as error:
            with error:
                reason = error.headers.get("x-ms-error-code", "")
            problem, again = f"HTTP {error.code} {reason}".strip(), error.code in (403, 429) or error.code >= 500
        except (urllib.error.URLError, TimeoutError) as error:
            problem, again = str(getattr(error, "reason", error)), True
        if not again or time.monotonic() >= give_up:
            raise SystemExit(f"{url.partition('?')[0]}: {problem}")
        print(f"{url.partition('?')[0]}: {problem}, asking again in {PAUSE_SECONDS} seconds", flush=True)
        time.sleep(PAUSE_SECONDS)


def token(resource):
    """A token for the resource, from the VM's own identity endpoint."""
    return json.loads(get(IDENTITY + urllib.parse.quote(resource, safe=""), {"Metadata": "true"}))["access_token"]


def mirror(account, container, folder):
    """Make the folder hold the container's blobs and nothing else, and return their names."""
    headers = {"Authorization": f"Bearer {token('https://storage.azure.com/')}", "x-ms-version": STORAGE_VERSION}
    base = f"https://{account}.blob.core.windows.net/{container}"

    names, marker = [], ""
    while True:
        page = ElementTree.fromstring(
            get(f"{base}?restype=container&comp=list&marker={urllib.parse.quote(marker, safe='')}", headers)
        )
        names += [name.text for name in page.iter("Name")]
        marker = page.findtext("NextMarker") or ""
        if not marker:
            break

    for name in names:
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", name):
            raise SystemExit(f"{container}: rename the blob {name!r}. Use letters, digits, dots, hyphens and underscores.")

    folder.mkdir(mode=0o755, parents=True, exist_ok=True)
    for old in folder.iterdir():
        if old.name not in names:
            old.unlink()
    for name in names:
        part = folder / f".{name}.part"
        part.write_bytes(get(f"{base}/{urllib.parse.quote(name)}", headers))
        part.replace(folder / name)
    return sorted(names)


def root_only(path, flags):
    """Open a file so that nobody but its owner, root, can read it."""
    return os.open(path, flags, 0o600)


def splunk_environment(names, password):
    """The lines Splunk's container reads: the administrator's password, the add-ons and the licence."""
    lines = [f"SPLUNK_PASSWORD={password}"]
    apps = [name for name in names if name.lower().endswith((".tgz", ".tar.gz", ".spl"))]
    licences = [name for name in names if name.lower().endswith((".lic", ".license"))]
    if len(licences) > 1:
        raise SystemExit(f"Keep one Splunk licence in the container, not {len(licences)}: {', '.join(licences)}.")
    if apps:
        lines.append("SPLUNK_APPS_URL=" + ",".join(f"{IN_CONTAINER}/{name}" for name in apps))
    if licences:
        lines.append(f"SPLUNK_LICENSE_URI={IN_CONTAINER}/{licences[0]}")
    return "\n".join(lines) + "\n"


def main(arguments):
    if arguments not in (["splunk"], ["defender"]):
        raise SystemExit("usage: siembiosis splunk|defender")
    what = arguments[0]
    settings = json.loads(SETTINGS.read_text(encoding="utf-8"))

    names = mirror(settings["storage_account"], what, FILES / what)
    print(f"{what}: {', '.join(names) or 'nothing uploaded'}")
    if what == "splunk":
        secret = f"https://{settings['key_vault']}.vault.azure.net/secrets/{settings['password_secret']}?api-version={VAULT_VERSION}"
        password = json.loads(get(secret, {"Authorization": f"Bearer {token('https://vault.azure.net')}"}))["value"]
        with open(SPLUNK_ENVIRONMENT, "w", encoding="utf-8", opener=root_only) as file:
            file.write(splunk_environment(names, password))
        with open(SPLUNK_PASSWORD, "w", encoding="utf-8", opener=root_only) as file:
            file.write(password + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
