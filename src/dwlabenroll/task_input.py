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

    actor: str
    request_id: str
    password: str = field(repr=False)

    def __post_init__(self) -> None:
        if not (
            isinstance(self.actor, str) and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", self.actor)
            and isinstance(self.request_id, str) and re.fullmatch(r"[0-9a-f]{32}", self.request_id)
            and isinstance(self.password, str) and re.fullmatch(r"[!-~]{16,128}", self.password)
        ):
            raise EnrollmentError("Invalid bounded operator credential request.")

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
