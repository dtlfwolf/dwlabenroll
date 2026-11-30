"""Local registry CLI. Only public grant material is written to stdout."""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path

from .domain import EnrollmentError, Task
from .gateway import GatewayTarget, GatewayTargetRegistry, OpenSshExecutor, TaskGateway
from .management import GatewayChannel, LocalChannel, ManagementChannel
from .registry import EnrollmentRegistry
from .staff import StaffManagement, SystemIdentityDirectory
from .storage import FileRegistry, OpenSshKeyIssuer, PrivateStorage


class RegistryCli:
    """Map command-line requests onto the enrollment application service."""

    def run(self, argv: list[str] | None = None) -> int:
        """Run a local operation and return its CLI exit status."""
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/dwlabenroll"))
        commands = parser.add_subparsers(dest="command", required=True)
        system = commands.add_parser("system-register")
        system.add_argument("--system", required=True)
        system.add_argument("--customer", required=True)
        commands.add_parser("system-list")
        task = commands.add_parser("task-register")
        for name in ("system", "task", "account", "python", "handler"):
            task.add_argument(f"--{name}", required=True)
        task.add_argument("--input-kind", choices=("none", Task.SECRET_INPUT), default="none")
        commands.add_parser("task-list").add_argument("--system", required=True)
        issue = commands.add_parser("grant-issue")
        for name in ("system", "task", "request-id", "expires-at"):
            issue.add_argument(f"--{name}", required=True)
        commands.add_parser("grant-list").add_argument("--system", required=True)
        commands.add_parser("grant-revoke").add_argument("--grant-id", required=True)
        manager = commands.add_parser("manager-set", help="Assign manager scopes (local root only)")
        manager.add_argument("--user", required=True)
        scope = manager.add_mutually_exclusive_group(required=True)
        scope.add_argument("--customer", action="append", dest="customers")
        scope.add_argument("--clear", action="store_true")
        commands.add_parser("management-serve", help=argparse.SUPPRESS)
        commands.add_parser("gateway-serve", help=argparse.SUPPRESS)
        target = commands.add_parser("gateway-target-set", help="Pin a satellite target and task (local root only)")
        for name in ("system", "task", "address", "source-address", "host-key"):
            target.add_argument(f"--{name}", required=True)
        commands.add_parser("gateway-target-clear").add_argument("--system", required=True)
        for command in ("run", "run-with-password"):
            request = commands.add_parser(command)
            for name in ("customer", "system", "task"):
                request.add_argument(f"--{name}", required=True)
            if command == "run-with-password":
                request.add_argument("--password-stdin", action="store_true")
        for command in ("staff-onboard", "staff-offboard", "access-grant", "access-revoke", "access-show", "audit-list"):
            managed = commands.add_parser(command)
            managed.add_argument("--customer", required=True)
            if command != "audit-list":
                managed.add_argument("--user", required=True)
            if command in {"access-grant", "access-revoke"}:
                managed.add_argument("--system", required=True)
                managed.add_argument("--task", required=True)
        args = parser.parse_args(argv)
        try:
            storage = PrivateStorage(args.state_dir)
            repository = FileRegistry(storage)
            if args.command in StaffManagement.FIELDS or args.command == "management-serve":
                return self._staff(args, repository)
            if args.command in {"gateway-serve", "gateway-target-set", "gateway-target-clear",
                                "run", "run-with-password"}:
                return self._gateway(args, repository)
            registry = EnrollmentRegistry(repository, OpenSshKeyIssuer(storage))
            if args.command == "system-register":
                result = registry.register_system(args.system, args.customer)
            elif args.command == "system-list":
                result = registry.systems()
            elif args.command == "task-register":
                result = registry.register_task(
                    args.system, Task(args.task, args.account, args.python, args.handler, args.input_kind)
                )
            elif args.command == "task-list":
                result = registry.tasks(args.system)
            elif args.command == "grant-issue":
                result = registry.issue(args.system, args.task, args.request_id, args.expires_at)
            elif args.command == "grant-list":
                result = registry.grants(args.system)
            else:
                result = registry.revoke(args.grant_id)
        except EnrollmentError as error:
            logging.error("dwlabenroll %s: %s", args.command, error)
            return 1
        except (OSError, KeyError, TypeError, ValueError):
            logging.error("dwlabenroll %s: registry storage error or invalid state.", args.command)
            return 1
        print(json.dumps(result, sort_keys=True))
        return 0

    @staticmethod
    def _staff(args: argparse.Namespace, repository: FileRegistry) -> int:
        command = args.command
        channel = ManagementChannel()
        if command == "management-serve":
            channel.serve_inherited(StaffManagement(repository, SystemIdentityDirectory()))
            return 0
        if command == "manager-set":
            if os.geteuid() != 0:
                raise EnrollmentError("Only local root can assign manager scopes.")
            reply = StaffManagement(repository, SystemIdentityDirectory()).process(
                0, command, {"user": args.user, "customers": args.customers or []},
            )
        else:
            fields = {name: getattr(args, name) for name in StaffManagement.FIELDS[command]}
            reply = RegistryCli._request(channel, command, fields)
        return RegistryCli._reply(command, reply)

    @staticmethod
    def _gateway(args: argparse.Namespace, repository: FileRegistry) -> int:
        command = args.command
        channel = GatewayChannel()
        if command == "gateway-serve":
            channel.serve_inherited(TaskGateway(repository, SystemIdentityDirectory(), OpenSshExecutor()))
            return 0
        if command in {"run", "run-with-password"}:
            fields = {name: getattr(args, name) for name in ("customer", "system", "task")}
            if command == "run-with-password":
                fields["password"] = RegistryCli._password(args.password_stdin)
            return RegistryCli._reply(command, RegistryCli._request(channel, command, fields))
        target = None
        if command == "gateway-target-set":
            target = GatewayTarget(args.address, args.source_address, args.host_key, args.task)
        result = GatewayTargetRegistry(repository).configure(os.geteuid(), args.system, target)
        return RegistryCli._reply(command, {"result": result})

    @staticmethod
    def _password(from_stdin: bool) -> str:
        """Collect a temporary secret without accepting an argument or environment variable."""
        from getpass import GetPassWarning, getpass
        import sys
        import warnings

        if from_stdin:
            if sys.stdin.isatty():
                raise EnrollmentError("Use the hidden prompt for a terminal.")
            return sys.stdin.readline(130).removesuffix("\n")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                password = getpass("Temporary account password: ")
                if password != getpass("Confirm temporary password: "):
                    raise EnrollmentError("Passwords did not match.")
                return password
        except (GetPassWarning, EOFError, KeyboardInterrupt):
            raise EnrollmentError("A controlling terminal is required for hidden input.") from None

    @staticmethod
    def _request(channel: LocalChannel, command: str, fields: dict) -> dict:
        try:
            return channel.request(command, fields)
        except (OSError, ValueError, RecursionError):
            raise EnrollmentError("Cannot reach the requested local enrollment service.") from None

    @staticmethod
    def _reply(command: str, reply: dict) -> int:
        if "error" in reply:
            logging.error("dwlabenroll %s request=%s: %s", command, reply.get("request_id", "-"), reply["error"])
            return 1
        print(json.dumps(reply, sort_keys=True))
        return 0


def main() -> int:
    """Run the local enrollment CLI."""
    return RegistryCli().run()
