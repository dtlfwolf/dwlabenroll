"""Local registry CLI. Only public grant material is written to stdout."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from .domain import EnrollmentError, Task
from .registry import EnrollmentRegistry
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
        commands.add_parser("task-list").add_argument("--system", required=True)
        issue = commands.add_parser("grant-issue")
        for name in ("system", "task", "request-id", "expires-at"):
            issue.add_argument(f"--{name}", required=True)
        commands.add_parser("grant-list").add_argument("--system", required=True)
        commands.add_parser("grant-revoke").add_argument("--grant-id", required=True)
        args = parser.parse_args(argv)
        try:
            storage = PrivateStorage(args.state_dir)
            registry = EnrollmentRegistry(FileRegistry(storage), OpenSshKeyIssuer(storage))
            if args.command == "system-register":
                result = registry.register_system(args.system, args.customer)
            elif args.command == "system-list":
                result = registry.systems()
            elif args.command == "task-register":
                result = registry.register_task(
                    args.system, Task(args.task, args.account, args.python, args.handler)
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


def main() -> int:
    """Run the local enrollment CLI."""
    return RegistryCli().run()
