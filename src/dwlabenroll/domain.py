"""Validated identities and policy values shared by the issuer and target."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PurePosixPath
import re


class EnrollmentError(RuntimeError):
    """The requested enrollment action is invalid, denied or unsafe."""


class Policy:
    """Constrain values used in storage paths and fixed SSH commands."""

    @staticmethod
    def identifier(value: str) -> str:
        """Accept a bounded ASCII identifier, not a path or shell fragment."""
        if not isinstance(value, str) or not re.fullmatch(
            r"[a-z0-9][a-z0-9_-]{0,62}", value
        ):
            raise EnrollmentError("Invalid registry identifier.")
        return value

    @staticmethod
    def operation(value: str) -> str:
        """Validate a dotted task name with no command-line syntax."""
        if not isinstance(value, str) or len(value) > 63 or not re.fullmatch(
            r"[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9][a-z0-9_-]*)*", value
        ):
            raise EnrollmentError("Invalid task name.")
        return value

    @staticmethod
    def account(value: str) -> str:
        """Require a syntactically valid dedicated, non-root account name."""
        if not isinstance(value, str) or value == "root" or not re.fullmatch(
            r"[a-z_][a-z0-9_-]{0,31}", value
        ):
            raise EnrollmentError("A non-root target account is required.")
        return value

    @staticmethod
    def executable(value: str) -> str:
        """Accept only a canonical absolute executable path without arguments."""
        if not isinstance(value, str) or len(value) > 512 or not re.fullmatch(
            r"(?:/[A-Za-z0-9_.-]+)+", value
        ) or any(part in {".", ".."} for part in value.split("/")):
            raise EnrollmentError("Expected a fixed absolute executable path.")
        return str(PurePosixPath(value))

    @staticmethod
    def timestamp(value: str) -> datetime:
        """Parse an explicit UTC timestamp at second precision."""
        try:
            if not isinstance(value, str) or not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
            ):
                raise ValueError
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            raise EnrollmentError("Expiry must use YYYY-MM-DDTHH:MM:SSZ.") from None

    @staticmethod
    def public_key(value: str) -> str:
        """Accept a single Ed25519 public key with no options or comment."""
        if not isinstance(value, str) or not re.fullmatch(
            r"ssh-ed25519 [A-Za-z0-9+/]{68}", value
        ):
            raise EnrollmentError("Invalid generated OpenSSH public key.")
        raw = base64.b64decode(value.split()[1], validate=True)
        if len(raw) != 51 or not raw.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"):
            raise EnrollmentError("Invalid generated OpenSSH public key.")
        return value


@dataclass(frozen=True)
class Task:
    """An installed handler with fixed arguments and optional bounded input."""

    name: str
    account: str
    python: str
    handler: str
    input_kind: str = "none"

    SECRET_INPUT = "operator-password-v1"

    def __post_init__(self) -> None:
        Policy.operation(self.name)
        Policy.account(self.account)
        Policy.executable(self.python)
        Policy.executable(self.handler)
        if self.input_kind not in {"none", self.SECRET_INPUT}:
            raise EnrollmentError("Unsupported task input protocol.")
        if self.python == self.handler:
            raise EnrollmentError("The task handler must differ from the Python interpreter.")

    def authorization(self, key: str, expiry: str, grant_id: str) -> str:
        """Render a public authorized_keys entry for the named OS account."""
        deadline = Policy.timestamp(expiry).strftime("%Y%m%d%H%M%SZ")
        Policy.identifier(grant_id)
        protocol = "" if self.input_kind == "none" else f" {self.input_kind}"
        return (
            f'restrict,expiry-time="{deadline}",command="{self.python} -I -m dwlabenroll.dispatch '
            f'{grant_id} {self.name} {self.account} {self.handler}{protocol}" '
            f'{Policy.public_key(key)} dwlabenroll-{grant_id}'
        )
