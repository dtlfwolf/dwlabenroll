"""Bounded local management transport with operating-system peer identity."""

from __future__ import annotations

import json
import logging
import os
import socket
import struct
import time

from .domain import EnrollmentError
from .staff import StaffManagement


class ManagementChannel:
    """One bounded request per Unix stream, with no caller identity in JSON."""

    SOCKET = "/run/dwlabenroll-management.sock"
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

    def serve_inherited(self, service: StaffManagement) -> None:
        """Serve a connected systemd socket, without acquiring a listener."""
        if os.geteuid() != 0:
            raise EnrollmentError("The management service must run as the registry owner (root).")
        with socket.socket(fileno=os.dup(0)) as connection:
            self.serve(connection, service)

    def serve(self, connection: socket.socket, service: StaffManagement) -> None:
        """Resolve authenticated peer UID and dispatch only staff management operations."""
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
                or operation not in StaffManagement.FIELDS or operation == "manager-set"
                or not isinstance(fields, dict)):
            operation, fields = "unknown", {}
        try:
            reply = service.process(uid, operation, fields)
        except (EnrollmentError, OSError, ValueError, TypeError):
            logging.error("staff-management uid=%s result=error reason=registry-unavailable", uid)
            reply = {"error": "Staff policy or audit storage is unavailable."}
        message = self._encode(reply)
        if len(message) > self.RESPONSE_BYTES:
            message = self._encode({"error": "Management response exceeds the supported size."})
        connection.settimeout(self.IO_TIMEOUT)
        try:
            connection.sendall(message)
        except OSError:
            logging.warning("staff-management uid=%s reply=not-delivered", uid)
