"""Bounded local management transport with operating-system peer identity."""

from __future__ import annotations

import json
import logging
import os
import socket
import struct
import time
from typing import Protocol

from .domain import EnrollmentError
from .host_proof import ProductScope
from .product_staff import ProductStaffManagement
from .staff import StaffManagement


class LocalRequestHandler(Protocol):
    """Serve an operation attributed to the OS-verified peer."""

    def process(self, uid: int, operation: str, fields: dict) -> dict: ...


class LocalChannel:
    """One bounded request per Unix stream, with no caller identity in JSON."""

    SOCKET: str
    OPERATIONS: frozenset[str]
    REQUEST_BYTES = 8192
    RESPONSE_BYTES = 1024 * 1024
    IO_TIMEOUT = 3.0
    CLIENT_TIMEOUT = 12.0

    @classmethod
    def _receive(cls, connection: socket.socket, maximum: int, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        data = bytearray()
        while len(data) <= maximum:
            wait = deadline - time.monotonic()
            if wait <= 0:
                raise TimeoutError("Management frame timed out.")
            connection.settimeout(wait)
            chunk = connection.recv(min(4096, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if b"\n" in chunk:
                if len(data) > maximum or data.count(b"\n") != 1 or not data.endswith(b"\n"):
                    break
                result = json.loads(data)
                if isinstance(result, dict):
                    return result
                break
        raise EnrollmentError("Invalid or oversized management frame.")

    @staticmethod
    def _encode(value: dict) -> bytes:
        return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"

    def request(self, operation: str, fields: dict) -> dict:
        """Send a CLI request to the locally provisioned management socket."""
        message = self._encode({"operation": operation, "fields": fields})
        if len(message) > self.REQUEST_BYTES:
            raise EnrollmentError("Management request is too large.")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(self.IO_TIMEOUT)
            connection.connect(self.SOCKET)
            connection.sendall(message)
            return self._receive(connection, self.RESPONSE_BYTES, self.CLIENT_TIMEOUT)

    def serve_inherited(self, service: LocalRequestHandler) -> None:
        """Serve a connected systemd socket, without acquiring a listener."""
        if os.geteuid() != 0:
            raise EnrollmentError("The management service must run as the registry owner (root).")
        with socket.socket(fileno=os.dup(0)) as connection:
            self.serve(connection, service)

    def serve(self, connection: socket.socket, service: LocalRequestHandler) -> None:
        """Resolve the peer UID and dispatch only operations exposed by this channel."""
        if connection.family != socket.AF_UNIX or connection.type != socket.SOCK_STREAM:
            raise EnrollmentError("A connected Unix stream socket is required.")
        credentials = struct.Struct("iII")
        _, uid, _ = credentials.unpack(
            connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credentials.size),
        )
        try:
            request = self._receive(connection, self.REQUEST_BYTES, self.IO_TIMEOUT)
        except (EnrollmentError, OSError, ValueError, RecursionError):
            request = {}
        operation, fields = request.get("operation"), request.get("fields")
        if (set(request) != {"operation", "fields"} or not isinstance(operation, str)
                or operation not in self.OPERATIONS
                or not isinstance(fields, dict)):
            operation, fields = "unknown", {}
        try:
            reply = service.process(uid, operation, fields)
        except (EnrollmentError, OSError, ValueError, TypeError):
            logging.error("enrollment socket=%s uid=%s result=error reason=registry-unavailable", self.SOCKET, uid)
            reply = {"error": "Enrollment policy or audit storage is unavailable."}
        message = self._encode(reply)
        if len(message) > self.RESPONSE_BYTES:
            message = self._encode({"error": "Management response exceeds the supported size."})
        connection.settimeout(self.IO_TIMEOUT)
        try:
            connection.sendall(message)
        except OSError:
            logging.warning("enrollment socket=%s uid=%s reply=not-delivered", self.SOCKET, uid)


class ManagementChannel(LocalChannel):
    """Expose staff policy management, but never task execution or root bootstrap."""

    SOCKET = "/run/dwlabenroll-management.sock"
    OPERATIONS = frozenset(StaffManagement.FIELDS) - {"manager-set"}


class GatewayChannel(LocalChannel):
    """Expose task requests, but no staff, target or key management."""

    SOCKET = "/run/dwlabenroll-gateway.sock"
    OPERATIONS = frozenset({"run", "run-with-password"})
    CLIENT_TIMEOUT = 110.0


class ProductStaffChannel(LocalChannel):
    """Expose staff assignments over the product's separate manager socket."""

    SOCKET = "product-staff"
    OPERATIONS = frozenset(ProductStaffManagement.FIELDS)
    CLIENT_TIMEOUT = 30.0

    def __init__(self, scope: ProductScope | None = None) -> None:
        if scope is not None:
            self.SOCKET = f"/run/dwlabenroll-staff-{scope.group('managers')}.sock"
