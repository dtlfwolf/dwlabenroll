"""Bounded operator assertions on the existing authenticated task transport."""

from dataclasses import asdict, dataclass, field
import json
import os
import re
import select
import time

from .domain import EnrollmentError


@dataclass(frozen=True)
class OperatorPassword:
    """In-memory payload; never put in an audit event, argv or environment."""

    MIN_LENGTH = 16
    MAX_LENGTH = 128
    REQUIREMENTS = f"{MIN_LENGTH}-{MAX_LENGTH} printable ASCII characters, no spaces"

    actor: str
    request_id: str
    password: str = field(repr=False)

    def __post_init__(self) -> None:
        if not (
            isinstance(self.actor, str) and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", self.actor)
            and isinstance(self.request_id, str) and re.fullmatch(r"[0-9a-f]{32}", self.request_id)
        ):
            raise EnrollmentError("Invalid bounded operator credential request.")
        self.validate_password(self.password)

    @classmethod
    def validate_password(cls, password: str) -> None:
        """Check the shared password policy without echoing any of the input."""
        if not isinstance(password, str):
            raise EnrollmentError("Invalid bounded operator credential request.")
        if len(password) < cls.MIN_LENGTH:
            raise EnrollmentError(f"Temporary password is too short; use at least {cls.MIN_LENGTH} characters.")
        if len(password) > cls.MAX_LENGTH:
            raise EnrollmentError(f"Temporary password is too long; use at most {cls.MAX_LENGTH} characters.")
        if not re.fullmatch(r"[!-~]+", password):
            raise EnrollmentError("Temporary password must use printable ASCII characters without spaces.")

    def frame(self) -> bytes:
        """Serialize the one-shot input over the private pipe or pinned SSH."""
        return json.dumps(asdict(self), ensure_ascii=True).encode("ascii") + b"\n"

    @classmethod
    def read(cls, descriptor: int) -> "OperatorPassword":
        """Read and validate one frame before launching the installed handler."""
        deadline = time.monotonic() + 4
        data = bytearray()
        while len(data) < 1024:
            wait = deadline - time.monotonic()
            if wait <= 0 or not select.select([descriptor], [], [], wait)[0]:
                break
            chunk = os.read(descriptor, 1024 - len(data))
            if not chunk:
                break
            data.extend(chunk)
            if b"\n" in chunk:
                if not data.endswith(b"\n") or data.count(b"\n") != 1:
                    break
                try:
                    fields = json.loads(data)
                    return cls(**fields)
                except (TypeError, ValueError, RecursionError):
                    break
        raise EnrollmentError("Invalid or incomplete task input frame.")
