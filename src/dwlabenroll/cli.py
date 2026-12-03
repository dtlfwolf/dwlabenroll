"""Local registry CLI. Only root's private bootstrap operation emits a secret."""

from __future__ import annotations

import argparse
import grp
import json
import logging
import os
import sys
from pathlib import Path

from .domain import EnrollmentError, Task
from .gateway import GatewayTarget, GatewayTargetRegistry
from .host_proof import HostProof, ProductScope
from .management import GatewayChannel, LocalChannel, ManagementChannel, ProductStaffChannel
from .onboarding import OrderOnboarding
from .product_registry import ProductGateway, ProductRegistries
from .product_staff import ProductStaffGateway, ProductStaffManagement
from .provider_policy import ProviderPolicyRegistry, ProviderRolePolicy
from .registry import EnrollmentRegistry
from .staff import StaffManagement, SystemIdentityDirectory
from .storage import FileRegistry, OpenSshKeyIssuer, PrivateStorage
from .task_input import OperatorPassword


class RegistryCli:
    """Map command-line requests onto the enrollment application service."""

    def run(self, argv: list[str] | None = None) -> int:
        """Run a local operation and return its CLI exit status."""
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/dwlabenroll"))
        parser.add_argument("--provider", help="Provider ID for product-scoped requests (default: dwlab)")
        parser.add_argument("--product", help="Product ID for product-scoped requests")
        commands = parser.add_subparsers(dest="command", required=True)
        commands.add_parser("product-groups")
        commands.add_parser("product-policy-init")
        prepare = commands.add_parser("order-host-prepare")
        prepare.add_argument("--customer", required=True)
        prepare.add_argument("--source-address", required=True)
        prepare.add_argument("--task-role", action="append", required=True)
        confirm = commands.add_parser("order-host-confirm")
        confirm.add_argument("--customer", required=True)
        confirm.add_argument("--address", required=True)
        commands.add_parser("order-host-show").add_argument("--customer", required=True)
        system = commands.add_parser("system-register")
        system.add_argument("--system", required=True)
        system.add_argument("--customer", required=True)
        commands.add_parser("system-list")
        commands.add_parser("customer-register").add_argument("--customer", required=True)
        task = commands.add_parser("task-register")
        self._order_or_system(task)
        for name in ("task", "account", "python", "handler"):
            task.add_argument(f"--{name}", required=True)
        task.add_argument("--input-kind", choices=("none", Task.SECRET_INPUT), default="none")
        self._order_or_system(commands.add_parser("task-list"))
        issue = commands.add_parser("grant-issue")
        self._order_or_system(issue)
        for name in ("task", "request-id", "expires-at"):
            issue.add_argument(f"--{name}", required=True)
        self._order_or_system(commands.add_parser("grant-list"))
        commands.add_parser("grant-revoke").add_argument("--grant-id", required=True)
        policy = commands.add_parser("provider-policy-enable", help="Enable order-based provider roles (local root only)")
        policy.add_argument("--operator-group", required=True)
        policy.add_argument("--admin-group", required=True)
        manager = commands.add_parser("manager-set", help="Assign manager scopes (local root only)")
        manager.add_argument("--user", required=True)
        scope = manager.add_mutually_exclusive_group(required=True)
        scope.add_argument("--customer", action="append", dest="customers")
        scope.add_argument("--clear", action="store_true")
        commands.add_parser("management-serve", help=argparse.SUPPRESS)
        commands.add_parser("product-staff-serve", help=argparse.SUPPRESS)
        for operation, fields in ProductStaffManagement.FIELDS.items():
            managed = commands.add_parser(operation)
            if "user" in fields:
                managed.add_argument("--user", required=True, help="Existing OS account")
            if "role" in fields:
                managed.add_argument("--role", required=True, choices=ProviderRolePolicy.ROLES)
        commands.add_parser("gateway-serve", help=argparse.SUPPRESS)
        target = commands.add_parser("gateway-target-set", help="Pin a satellite target and task (local root only)")
        for name in ("system", "task", "address", "source-address", "host-key"):
            target.add_argument(f"--{name}", required=True)
        commands.add_parser("gateway-target-clear").add_argument("--system", required=True)
        order_target = commands.add_parser("order-target-set", help="Pin a customer task and role (local root only)")
        for name in ("customer", "task", "address", "source-address", "host-key"):
            order_target.add_argument(f"--{name}", required=True)
        order_target.add_argument("--role", required=True, choices=ProviderRolePolicy.ROLES)
        clear = commands.add_parser("order-target-clear")
        clear.add_argument("--customer", required=True)
        clear.add_argument("--task", required=True)
        for command in ("run", "run-with-password"):
            epilog = (f"Temporary password: {OperatorPassword.REQUIREMENTS}."
                      if command == "run-with-password" else None)
            request = commands.add_parser(command, epilog=epilog)
            for name in ("customer", "task"):
                request.add_argument(f"--{name}", required=True)
            request.add_argument("--system", help="Legacy policy only")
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
            scope = self._scope(args)
            storage = PrivateStorage(args.state_dir)
            repository = FileRegistry(storage)
            if args.command == "product-staff-serve":
                if scope is not None:
                    raise EnrollmentError("The staff socket service selects the request's product scope.")
                ProductStaffChannel().serve_inherited(ProductStaffGateway(ProductRegistries(args.state_dir)))
                return 0
            if args.command in ProductStaffManagement.FIELDS:
                return self._product_staff(args, scope)
            if args.command == "product-groups":
                print(json.dumps(self._groups(scope), sort_keys=True))
                return 0
            if scope and args.command not in {"run", "run-with-password"}:
                supported = {
                    "product-policy-init", "order-host-prepare", "order-host-confirm", "order-host-show",
                    "system-register", "system-list", "customer-register", "task-register",
                    "task-list", "grant-issue", "grant-list", "grant-revoke", "audit-list",
                }
                if args.command not in supported or os.geteuid() != 0:
                    raise EnrollmentError("Unsupported or unauthorized product configuration command.")
                repository = ProductRegistries(args.state_dir).open(
                    scope, create=args.command == "product-policy-init",
                )
                storage = repository.storage
            if args.command in StaffManagement.FIELDS or args.command == "management-serve":
                return self._staff(args, repository)
            if args.command in {"gateway-serve", "gateway-target-set", "gateway-target-clear",
                                "order-target-set", "order-target-clear", "run", "run-with-password"}:
                return self._gateway(args, repository, scope)
            registry = EnrollmentRegistry(repository, OpenSshKeyIssuer(storage))
            if args.command == "product-policy-init":
                groups = self._groups(scope)
                result = self._enable_groups(repository, groups["operator_group"], groups["admin_group"])
            elif args.command in {"order-host-prepare", "order-host-confirm", "order-host-show"}:
                result = self._onboard(args, repository, scope)
            elif args.command == "provider-policy-enable":
                result = self._enable_policy(args, repository)
            elif args.command == "system-register":
                result = registry.register_system(args.system, args.customer)
            elif args.command == "customer-register":
                result = registry.register_customer(args.customer)
            elif args.command == "system-list":
                result = registry.systems()
            elif args.command == "task-register":
                result = registry.register_task(
                    self._system(args, registry), Task(args.task, args.account, args.python, args.handler, args.input_kind)
                )
            elif args.command == "task-list":
                result = registry.tasks(self._system(args, registry))
            elif args.command == "grant-issue":
                result = registry.issue(self._system(args, registry), args.task, args.request_id, args.expires_at)
            elif args.command == "grant-list":
                result = registry.grants(self._system(args, registry))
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
    def _scope(args: argparse.Namespace) -> ProductScope | None:
        if args.provider is not None and args.product is None:
            raise EnrollmentError("--provider requires --product.")
        return ProductScope(args.provider or "dwlab", args.product) if args.product is not None else None

    @staticmethod
    def _groups(scope: ProductScope | None) -> dict[str, str]:
        if scope is None:
            raise EnrollmentError("Specify --product for product provisioning.")
        return {
            "operator_group": scope.group("operators"),
            "admin_group": scope.group("admins"),
            "manager_group": scope.group("managers"),
        }

    @staticmethod
    def _onboard(args: argparse.Namespace, repository: FileRegistry, scope: ProductScope | None) -> dict:
        if scope is None or os.geteuid() != 0:
            raise EnrollmentError("Host onboarding requires a product scope and root.")
        onboarding = OrderOnboarding(repository, scope)
        if args.command == "order-host-show":
            return onboarding.show(0, args.customer)
        if args.command == "order-host-prepare":
            tasks = dict(item.split("=", 1) for item in args.task_role)
            if len(tasks) != len(args.task_role):
                raise EnrollmentError("Duplicate task role.")
            return onboarding.prepare(0, args.customer, tasks, args.source_address)
        proof = sys.stdin.buffer.read(HostProof.MAX_BYTES + 1)
        if len(proof) > HostProof.MAX_BYTES:
            raise EnrollmentError("Satellite host proof is too large.")
        return onboarding.confirm(0, args.customer, args.address, json.loads(proof))

    @staticmethod
    def _order_or_system(parser: argparse.ArgumentParser) -> None:
        selector = parser.add_mutually_exclusive_group(required=True)
        selector.add_argument("--customer")
        selector.add_argument("--system")

    @staticmethod
    def _system(args: argparse.Namespace, registry: EnrollmentRegistry) -> str:
        return args.system if args.system is not None else registry.system_for_customer(args.customer)

    @staticmethod
    def _enable_policy(args: argparse.Namespace, repository: FileRegistry) -> dict:
        return RegistryCli._enable_groups(repository, args.operator_group, args.admin_group)

    @staticmethod
    def _enable_groups(repository: FileRegistry, operator_group: str, admin_group: str) -> dict:
        uid = os.geteuid()
        if uid != 0:
            raise EnrollmentError("Only provider root can configure the provider role policy.")
        policy = ProviderRolePolicy(operator_group, admin_group)
        try:
            operator_group = grp.getgrnam(policy.operator_group)
            admin_group = grp.getgrnam(policy.admin_group)
        except KeyError:
            raise EnrollmentError("Create both provider role groups in the OS before enabling the policy.") from None
        if 0 in {operator_group.gr_gid, admin_group.gr_gid} or operator_group.gr_gid == admin_group.gr_gid:
            raise EnrollmentError("The provider roles must use distinct non-root OS group IDs.")
        return ProviderPolicyRegistry(repository).enable(uid, policy)

    @staticmethod
    def _product_staff(args: argparse.Namespace, scope: ProductScope | None) -> int:
        if scope is None:
            raise EnrollmentError("Specify --product for product staff management.")
        command = args.command
        fields = {name: getattr(args, name) for name in ProductStaffManagement.FIELDS[command]}
        fields.update(provider=scope.provider, product=scope.product)
        if os.geteuid() == 0:
            service = ProductStaffGateway(ProductRegistries(args.state_dir))
            reply = service.process(0, command, fields)
        else:
            reply = RegistryCli._request(ProductStaffChannel(scope), command, fields)
        return RegistryCli._reply(command, reply)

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
        elif command == "audit-list" and os.geteuid() == 0:
            reply = StaffManagement(repository, SystemIdentityDirectory()).process(
                0, command, {"customer": args.customer},
            )
        else:
            fields = {name: getattr(args, name) for name in StaffManagement.FIELDS[command]}
            reply = RegistryCli._request(channel, command, fields)
        return RegistryCli._reply(command, reply)

    @staticmethod
    def _gateway(args: argparse.Namespace, repository: FileRegistry, scope: ProductScope | None) -> int:
        command = args.command
        channel = GatewayChannel()
        if command == "gateway-serve":
            channel.serve_inherited(ProductGateway(repository))
            return 0
        if command in {"run", "run-with-password"}:
            fields = {"customer": args.customer, "task": args.task}
            if scope:
                fields.update(provider=scope.provider, product=scope.product)
                gids = set(os.getgroups()) | {os.getegid()}
                for role in ("admins", "operators"):
                    group = scope.group(role)
                    try:
                        if grp.getgrnam(group).gr_gid in gids:
                            channel.SOCKET = f"/run/dwlabenroll-gateway-{group}.sock"
                            break
                    except KeyError:
                        continue
                else:
                    raise EnrollmentError("No current product role group in this login session.")
            if args.system is not None:
                fields["system"] = args.system
            if command == "run-with-password":
                fields["password"] = RegistryCli._password(args.password_stdin)
            return RegistryCli._reply(command, RegistryCli._request(channel, command, fields))
        target = None
        if command in {"gateway-target-set", "order-target-set"}:
            target = GatewayTarget(args.address, args.source_address, args.host_key, args.task)
        targets = GatewayTargetRegistry(repository)
        if command in {"order-target-set", "order-target-clear"}:
            result = targets.configure_order(os.geteuid(), args.customer, args.task, target, getattr(args, "role", None))
        else:
            result = targets.configure(os.geteuid(), args.system, target)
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
            password = sys.stdin.readline(OperatorPassword.MAX_LENGTH + 2).removesuffix("\n")
            OperatorPassword.validate_password(password)
            return password
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                password = getpass(f"Temporary account password ({OperatorPassword.REQUIREMENTS}): ")
                OperatorPassword.validate_password(password)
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
