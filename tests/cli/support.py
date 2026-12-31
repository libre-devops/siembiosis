"""What the tests of ldo-siem share: a folder in place of the repository's top, and an Azure CLI played by
a function, so nothing is signed in to and nothing is applied.

Run: python3 -m unittest discover -s tests/cli
"""

import base64
import io
import json
import pathlib
import sys
import tempfile
import types
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout

REPOSITORY = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPOSITORY / "cli"))

from ldo_siem import cli, estate  # noqa: E402  (the path is set on the line above)

SUBSCRIPTION = "00000000-0000-0000-0000-000000000000"


def value(tag, content):
    """One value in a certificate's encoding. A length over 127 is written in the long form."""
    length = len(content)
    size = bytes([length]) if length < 0x80 else bytes([0x80 | ((length.bit_length() + 7) // 8)]) + length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + content


def made(expires, serial=1, versioned=True, padding=0):
    """A certificate's outline as PEM: a serial number, an issuer, two dates and nothing that signs."""
    after = value(0x18 if len(expires) == 15 else 0x17, expires.encode())
    validity = value(0x30, value(0x17, b"260101000000Z") + after)
    version = value(0xA0, value(0x02, b"\x02")) if versioned else b""
    issuer = value(0x30, value(0x0C, b"x" * padding))
    signed = value(0x30, version + value(0x02, bytes([serial])) + value(0x30, b"") + issuer + validity + value(0x30, b""))
    whole = value(0x30, signed + value(0x30, b"") + value(0x03, b"\x00"))
    body = base64.b64encode(whole).decode()
    lines = "\n".join(body[at : at + 64] for at in range(0, len(body), 64))
    return f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"


# Three certificates: one with days left at the end of 2026, one with months, one with a year.
OLD = made("270105000000Z", serial=1)
NEW = made("270623101112Z", serial=2)
NEWER = made("280101000000Z", serial=3)


class Refuse:
    """An answer the Azure CLI gives when Azure says no."""

    def __init__(self, said="Forbidden"):
        self.said = said


class Azure:
    """Plays the Azure CLI, and PowerShell where a stack would be applied.

    Each answer is kept under words that are all in the command it answers, and the first that fits is
    given. An answer is text, something to turn into JSON, a Refuse, or a function of the command.
    """

    def __init__(self, *answers, applies=0):
        # "account show" as one phrase: a storage command has --account-name and --only-show-errors in it.
        # Last of all, no test server to start or to take off a rule and no stream of Defender's to stop,
        # which is what a destroy asks about first, and no Logic App that changes incidents, which is what
        # an apply with the test server asks about first.
        self.answers = [
            (("account show",), SUBSCRIPTION),
            *answers,
            (("vm", "get-instance-view"), Refuse("(ResourceGroupNotFound) Resource group could not be found.")),
            (("--method get", "api.security.microsoft.com/api/dataExportSettings"), {"value": []}),
            (("dataCollectionRuleAssociations",), Refuse("(ResourceGroupNotFound) Resource group could not be found.")),
            (("--method get", "Microsoft.Logic/workflows/", "-incidents-004?api-version"), Refuse("(ResourceNotFound) The Resource was not found.")),
            # And nothing of AWS's stack in Azure, which a destroy of all asks about where no method is set.
            (("group", "exists"), "false"),
            (("--method get", "dataConnectors?api-version"), {"value": []}),
        ]
        self.asked, self.applied, self.applies = [], [], applies

    def __call__(self, command, env=None, **_):
        if command[0] == "pwsh":
            operation, stack = (command[command.index(option) + 1] for option in ("-Operation", "-Stack"))
            self.applied.append((operation, stack, {name[7:]: value for name, value in (env or {}).items() if name.startswith("TF_VAR_")}))
            return types.SimpleNamespace(returncode=self.applies, stdout="", stderr="")
        if command[0] != "az":
            raise AssertionError(f"nothing but the Azure CLI and PowerShell is run: {command[0]}")
        self.asked.append(command)
        whole = " ".join(command[1:])
        for words, reply in self.answers:
            if all(word in whole for word in words):
                reply = reply(command) if callable(reply) else reply
                if isinstance(reply, Refuse):
                    return types.SimpleNamespace(returncode=1, stdout="", stderr=reply.said)
                return types.SimpleNamespace(returncode=0, stdout=reply if isinstance(reply, str) else json.dumps(reply), stderr="")
        raise AssertionError(f"nothing here answers: az {whole[:200]}")

    def argument(self, command, option):
        """What a command gave for one of its options."""
        return command[command.index(option) + 1]


def rows(*found):
    """What the workspace answers a query with: the rows given, each a dictionary by column."""
    columns = list(found[0]) if found else []
    return {"tables": [{"name": "PrimaryResult", "columns": [{"name": name, "type": "string"} for name in columns], "rows": [[row[name] for name in columns] for row in found]}]}


class Estate(unittest.TestCase):
    """A test with a folder of its own in place of the repository's top, and an empty environment."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        for patch in (
            unittest.mock.patch.object(estate, "REPOSITORY", self.folder),
            unittest.mock.patch.dict(estate.os.environ, {}, clear=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.said, self.ended = "", None

    def ldo_siem(self, *arguments, azure=None):
        """What a command prints. What it says beside that is in self.said, and how it ended in self.ended.

        A command that stops with a reason raises SystemExit with it, as it would at a terminal.
        """
        with (
            unittest.mock.patch.object(estate.subprocess, "run", azure or Azure()),
            redirect_stdout(io.StringIO()) as printed,
            redirect_stderr(io.StringIO()) as said,
        ):
            try:
                cli.main(["--workspace", "dev", *arguments])
            except SystemExit as ended:
                self.ended = ended.code
                if isinstance(ended.code, str):
                    raise
            finally:
                self.said = said.getvalue()
        return printed.getvalue()

    def kept(self):
        return estate.read_settings("dev")
