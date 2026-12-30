"""Give Microsoft a new certificate for Splunk, and take the old one away once Splunk has changed over.

    ldo-siem certificate rotate splunk.crt.pem   add a certificate beside the one held, and apply
    ldo-siem certificate rotate                  the same, with the certificate the test server holds
    ldo-siem certificate retire                  take away whichever expires sooner, and apply
    ldo-siem certificate list                    what is held, and whether the app registration has it
    ldo-siem certificate show                    print the test server's public certificate
    ldo-siem certificate new                     make a new pair on the test server, and print its certificate

03-to-splunk holds up to two certificates for Splunk, and Splunk can sign in with either. So a change
has no gap: rotate adds the new one, Splunk changes over when it suits, and retire drops the old one.
Both keep the change in <workspace>.tfvars.json and then apply 03-to-splunk, and 05-observability where
it is in use, since that stack watches the day each certificate expires.

Only a public certificate is ever kept. A file that holds a private key is refused.
"""

import base64
import binascii
import datetime
import hashlib
import pathlib
import re
import sys

from ldo_siem import estate, terraform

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
            "Once Splunk signs in with the newer, `ldo-siem certificate retire` drops the other. Then add this one."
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
    """The certificate a script prints on the test server."""
    printed, complained = estate.on_server(names, script)
    if not BLOCK.search(printed):
        raise SystemExit(f"The test server {names.server} printed no certificate:\n{printed}\n{complained}".rstrip())
    return public(printed)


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
        return f"No certificate is kept for {names.workspace}. `ldo-siem certificate rotate` keeps one."
    there = registered(names)
    lines = []
    for place, pem in certificates.items():
        if there is None:
            state = "Microsoft Entra ID could not be asked whether it is there"
        elif thumbprint(pem) in there:
            state = f"on {names.app}"
        else:
            state = f"not on {names.app} yet: `ldo-siem apply to-splunk` puts it there"
        lines.append(f"{place}: {describe(pem)}, {state}")
    for other in sorted((there or set()) - {thumbprint(pem) for pem in certificates.values()}):
        lines.append(f"{names.app} also holds {other}, which is not kept here.")
    return "\n".join(lines)


def follow(workspace):
    """Keep the certificate the test server holds, where it is not kept yet, and say what was done."""
    names = estate.Names(workspace)
    settings = estate.read_settings(workspace)
    changed, said = add(settings, on_server(names, f"cat {FOLDER}/siembiosis.crt.pem"))
    if changed is not settings:
        estate.write_settings(workspace, changed)
    return f"The test server's certificate. {said}"


def watched(names):
    """Whether 05-observability is applied here. It is never applied where it was not already."""
    return bool(estate.az("group", "exists", "--name", names.observability_group))


def applied(chosen, names):
    """Apply what a change to the certificates touches, and say what Microsoft then holds."""
    if chosen.no_apply:
        print("Nothing is applied. Microsoft has the change once to-splunk is applied, and observability where it is in use.")
        return 0
    ended = terraform.operate(chosen.workspace, "apply", "to-splunk")
    if ended:
        print("to-splunk did not apply, so Microsoft does not have the change. It is kept: `ldo-siem apply to-splunk` tries again.", file=sys.stderr)
        return ended
    if watched(names):
        ended = terraform.operate(chosen.workspace, "apply", "observability")
        if ended:
            print("observability did not apply, so its alert still watches the old certificates: `ldo-siem apply observability` tries again.", file=sys.stderr)
            return ended
    else:
        print(f"05-observability is not applied in {chosen.workspace}, so it is left alone.")
    print(held(names, estate.read_settings(chosen.workspace)))
    return 0


def rotate(chosen):
    names = estate.Names(chosen.workspace)
    settings = estate.read_settings(chosen.workspace)
    pem = public(chosen.file.read_text(encoding="utf-8")) if chosen.file else on_server(names, f"cat {FOLDER}/siembiosis.crt.pem")
    changed, said = add(settings, pem)
    if changed is not settings:
        estate.write_settings(chosen.workspace, changed)
    print(said)
    return applied(chosen, names)


def drop(chosen):
    names = estate.Names(chosen.workspace)
    changed, said = retire(estate.read_settings(chosen.workspace))
    estate.write_settings(chosen.workspace, changed)
    print(said)
    return applied(chosen, names)


def register(commands, shared):
    about = commands.add_parser("certificate", help="change the certificate Splunk signs in to Microsoft with", description=__doc__.partition("\n\n")[2])
    actions = about.add_subparsers(dest="action", required=True, metavar="<action>")

    put = actions.add_parser("rotate", parents=[shared], help="add a certificate beside the one held, and apply")
    put.add_argument("file", nargs="?", type=pathlib.Path, help="the public certificate in PEM. Left out, the test server's own is taken")
    put.set_defaults(run=rotate)

    take = actions.add_parser("retire", parents=[shared], help="take away whichever certificate expires sooner, and apply")
    take.set_defaults(run=drop)

    for action in (put, take):
        action.add_argument("--no-apply", action="store_true", help="keep the change and apply nothing")

    listed = actions.add_parser("list", parents=[shared], help="what is held, the day each expires, and whether the app registration has it")
    listed.set_defaults(run=lambda chosen: print(held(estate.Names(chosen.workspace), estate.read_settings(chosen.workspace))))

    show = actions.add_parser("show", parents=[shared], help="print the test server's public certificate")
    show.set_defaults(run=lambda chosen: print(on_server(estate.Names(chosen.workspace), f"cat {FOLDER}/siembiosis.crt.pem"), end=""))

    new = actions.add_parser("new", parents=[shared], help="make a new pair on the test server, and print its public certificate")
    new.set_defaults(run=lambda chosen: print(on_server(estate.Names(chosen.workspace), NEW_PAIR), end=""))
