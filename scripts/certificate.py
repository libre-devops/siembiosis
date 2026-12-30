#!/usr/bin/env python3
"""Give Microsoft a new certificate for Splunk, and take the old one away once Splunk has changed over.

    certificate.py add splunk.crt.pem   keep a certificate beside the one already kept
    certificate.py add                  the same, with the certificate the test server holds
    certificate.py retire               stop keeping whichever expires sooner
    certificate.py held                 what is kept, and whether the app registration has it
    certificate.py show                 print the test server's public certificate
    certificate.py new                  make a new pair on the test server, and print its certificate

03-to-splunk holds up to two certificates for Splunk, and Splunk can sign in with either. So a change
has no gap: `just rotate-certificate` adds the new one and applies, Splunk changes over when it suits,
and `just retire-certificate` drops the old one. This script only changes what is kept in
<workspace>.tfvars.json. The recipes apply 03-to-splunk afterwards, and 05-observability where it is in
use, since that stack watches the day each certificate expires.

Only a public certificate is ever kept. A file that holds a private key is refused.
"""

import argparse
import base64
import binascii
import datetime
import hashlib
import os
import pathlib
import re
import sys

import estate

# The two places 03-to-splunk has for a certificate. Neither comes first.
PLACES = ("splunk_certificate", "splunk_second_certificate")

BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.DOTALL)

FOLDER = "/etc/siembiosis"
# The server's own script makes a pair only where there is none, so the pair in use is moved aside first.
# Its files stay beside the new ones, for a Splunk that has not changed over.
NEW_PAIR = f"""set -eu
cd {FOLDER}
if [ -f siembiosis.bundle.pem ]; then
  for part in crt key bundle; do mv -f "siembiosis.$part.pem" "siembiosis.$part.previous.pem"; done
fi
/usr/local/sbin/siembiosis-certificate
cat siembiosis.crt.pem"""


def public(text):
    """The first certificate in a text, as PEM and nothing else."""
    if "PRIVATE KEY" in text:
        raise SystemExit("That holds a private key. Only the public certificate leaves Splunk: the key stays there.")
    found = BLOCK.search(text)
    if not found:
        raise SystemExit("That is not a certificate in PEM: it has no -----BEGIN CERTIFICATE----- block.")
    body = "".join(found.group(1).split())
    lines = "\n".join(body[at : at + 64] for at in range(0, len(body), 64))
    return f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"


def der(pem):
    """The certificate as the bytes its thumbprint is taken from."""
    try:
        return base64.b64decode("".join(BLOCK.search(pem).group(1).split()), validate=True)
    except (AttributeError, binascii.Error) as error:
        raise SystemExit("That is not a certificate in PEM.") from error


def thumbprint(pem):
    """How Microsoft Entra ID and Splunk both name a certificate."""
    return hashlib.sha1(der(pem), usedforsecurity=False).hexdigest().upper()


def piece(data, at):
    """One value of a certificate's encoding: its tag, what it holds, and where the next one starts."""
    tag, length, at = data[at], data[at + 1], at + 2
    if length & 0x80:
        count = length & 0x7F
        length, at = int.from_bytes(data[at : at + count], "big"), at + count
    if at + length > len(data):
        raise ValueError("a value runs past the end")
    return tag, data[at : at + length], at + length


def expires(pem):
    """The moment a certificate stops being valid, which is written inside it."""
    try:
        _, certificate, _ = piece(der(pem), 0)
        _, signed, _ = piece(certificate, 0)
        tag, _, after = piece(signed, 0)
        at = after if tag == 0xA0 else 0  # the version comes first, when it is there at all
        for _ in ("serial number", "algorithm", "issuer"):
            _, _, at = piece(signed, at)
        _, validity, _ = piece(signed, at)
        _, _, at = piece(validity, 0)
        tag, text, _ = piece(validity, at)
        form = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
        return datetime.datetime.strptime(text.decode("ascii"), form).replace(tzinfo=datetime.timezone.utc)
    except (IndexError, ValueError) as error:
        raise SystemExit("That certificate could not be read: the day it expires was not where one keeps it.") from error


def days_left(pem, now=None):
    """The days a certificate has left, as a number that is below zero once it has expired."""
    return (expires(pem) - (now or datetime.datetime.now(datetime.timezone.utc))) / datetime.timedelta(days=1)


def describe(pem, now=None):
    """A certificate in a line: its thumbprint and its last day."""
    left = days_left(pem, now)
    when = f"in {int(left)} days" if left >= 0 else f"{int(-left)} days ago"
    return f"{thumbprint(pem)}, expires {expires(pem):%Y-%m-%d}, {when}"


def kept(settings):
    """The certificates kept, by the place each has."""
    return {place: settings[place] for place in PLACES if settings.get(place)}


def add(settings, pem):
    """The settings with a certificate kept beside the one there, and what to say about it."""
    held = kept(settings)
    for place, other in held.items():
        if thumbprint(other) == thumbprint(pem):
            return settings, f"That certificate is already kept, as {place}."
    free = [place for place in PLACES if place not in held]
    if not free:
        listed = "\n".join(f"  {place}: {describe(other)}" for place, other in held.items())
        raise SystemExit(
            f"Two certificates are kept already, and Splunk may be using either:\n{listed}\n"
            "Once Splunk signs in with the newer, `just retire-certificate` drops the other. Then add this one."
        )
    return {**settings, free[0]: pem}, f"Kept as {free[0]}: {describe(pem)}."


def retire(settings):
    """The settings without the certificate that expires sooner, and what to say about it."""
    held = kept(settings)
    if len(held) < 2:
        raise SystemExit("One certificate or none is kept. Retiring it would leave Splunk nothing to sign in with: add the new one first.")
    place = min(held, key=lambda one: expires(held[one]))
    left = {name: value for name, value in settings.items() if name != place}
    return left, f"No longer kept: {describe(held[place])}. After the next apply only {thumbprint(next(iter(kept(left).values())))} signs in."


def on_server(names, script):
    """What a script prints on the test server. Nothing can connect to it, so Azure runs the script there."""
    try:
        said = estate.az(
            "vm", "run-command", "invoke", "--command-id", "RunShellScript",
            "--resource-group", names.server_group, "--name", names.server,
            "--scripts", script, "--query", "value[0].message", "--output", "tsv", text=True,
        )
    except estate.Refused as refused:
        raise SystemExit(f"The test server {names.server} could not be asked: {refused}") from refused
    if not BLOCK.search(said):
        raise SystemExit(f"The test server {names.server} printed no certificate:\n{said}")
    return public(said)


def registered(names):
    """The thumbprints of the certificates the app registration holds, or None when nobody may ask."""
    try:
        apps = estate.az("ad", "app", "list", "--filter", f"displayName eq '{names.app}'", "--query", "[].appId")
        if not apps:
            return set()
        found = estate.az("ad", "app", "credential", "list", "--id", apps[0], "--cert", "--query", "[].customKeyIdentifier")
    except estate.Refused:
        return None
    return {as_thumbprint(one) for one in found or [] if one}


def as_thumbprint(identifier):
    """A key's identifier as a thumbprint. Microsoft Entra ID gives it in hexadecimal, or in base64."""
    if re.fullmatch(r"[0-9A-Fa-f]{40}", identifier):
        return identifier.upper()
    try:
        return base64.b64decode(identifier, validate=True).hex().upper()
    except (binascii.Error, ValueError):
        return identifier.upper()


def held(names, settings):
    """Each certificate kept, and whether the app registration has it yet."""
    certificates = kept(settings)
    if not certificates:
        return f"No certificate is kept for {names.workspace}. `just rotate-certificate` keeps one."
    there = registered(names)
    lines = []
    for place, pem in certificates.items():
        if there is None:
            state = "Microsoft Entra ID could not be asked whether it is there"
        elif thumbprint(pem) in there:
            state = f"on {names.app}"
        else:
            state = f"not on {names.app} yet: apply to-splunk"
        lines.append(f"{place}: {describe(pem)}, {state}")
    for other in sorted((there or set()) - {thumbprint(pem) for pem in certificates.values()}):
        lines.append(f"{names.app} also holds {other}, which is not kept here.")
    return "\n".join(lines)


def main(arguments):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workspace", default=os.environ.get("TF_WORKSPACE", "dev"), help="the environment, which is the Terraform workspace")
    actions = parser.add_subparsers(dest="action", required=True)
    put = actions.add_parser("add", help="keep a certificate beside the one already kept")
    put.add_argument("file", nargs="?", type=pathlib.Path, help="the public certificate in PEM. Left out, the test server's own is taken")
    actions.add_parser("retire", help="stop keeping the certificate that expires sooner")
    actions.add_parser("held", help="what is kept, and whether the app registration has it")
    actions.add_parser("show", help="print the test server's public certificate")
    actions.add_parser("new", help="make a new pair on the test server, and print its public certificate")
    actions.add_parser("watched", help="succeed when 05-observability is applied here, which watches the certificates")
    chosen = parser.parse_args(arguments)
    names = estate.Names(chosen.workspace)

    if chosen.action == "show":
        print(on_server(names, f"cat {FOLDER}/siembiosis.crt.pem"), end="")
    elif chosen.action == "new":
        print(on_server(names, NEW_PAIR), end="")
    elif chosen.action == "held":
        print(held(names, estate.read_settings(chosen.workspace)))
    elif chosen.action == "watched":
        sys.exit(0 if estate.az("group", "exists", "--name", names.observability_group) else 1)
    else:
        settings = estate.read_settings(chosen.workspace)
        if chosen.action == "retire":
            changed, said = retire(settings)
        else:
            # An empty name is no file: `just rotate-certificate` passes one when it is given none.
            given = chosen.file if chosen.file and str(chosen.file) != "." else None
            pem = public(given.read_text(encoding="utf-8")) if given else on_server(names, f"cat {FOLDER}/siembiosis.crt.pem")
            changed, said = add(settings, pem)
        if changed != settings:
            estate.write_settings(chosen.workspace, changed)
        print(said)


if __name__ == "__main__":
    main(sys.argv[1:])
