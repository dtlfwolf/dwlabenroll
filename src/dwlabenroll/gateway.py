"""Authorize and audit provider-side execution of registered no-argument tasks."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Protocol
from uuid import uuid4

from .domain import EnrollmentError, Policy, Task
from .provider_policy import CustomerOrders, ProviderRolePolicy
from .staff import IdentityDirectory, OPERATORS, StaffIdentity
from .storage import FileRegistry, PrivateStorage
from .task_input import OperatorPassword


@dataclass(frozen=True)
class GatewayTarget:
    """An administrator-pinned IPv4 satellite endpoint and one approved task."""

    address: str
    source_address: str
    host_key: str
    task: str

    def __post_init__(self) -> None:
        Policy.public_key(self.host_key)
        Policy.operation(self.task)
        try:
            if not isinstance(self.address, str) or not isinstance(self.source_address, str):
                raise ValueError
            addresses = [IPv4Address(value) for value in (self.address, self.source_address)]
            if any(address.is_unspecified or address.is_multicast or address.is_loopback
                   or address.is_reserved or address.is_link_local for address in addresses) or addresses[0] == addresses[1]:
                raise ValueError
        except ValueError:
            raise EnrollmentError("Distinct unicast VPN IPv4 addresses are required.") from None


@dataclass(frozen=True)
class TaskInvocation:
    """Trusted invocation data resolved from the root-controlled registry."""

    system: str
    target: GatewayTarget
    task: Task
    identity: Path
    credentials: OperatorPassword | None = field(default=None, repr=False)


class TaskExecutor(Protocol):
    """Execute an authorized task and return a non-sensitive outcome."""

    def execute(self, invocation: TaskInvocation) -> str: ...


class OpenSshExecutor:
    """Run the exact registered task over pinned SSH, without user-controlled options."""

    def execute(self, invocation: TaskInvocation) -> str:
        target = invocation.target
        try:
            storage = PrivateStorage(invocation.identity.parent)
            storage.validate()
            with storage.open_private(invocation.identity), tempfile.TemporaryDirectory(prefix="dwlabenroll-") as temporary:
                known_hosts = Path(temporary) / "known_hosts"
                known_hosts.write_text(f"{invocation.system} {target.host_key}\n", encoding="ascii")
                result = subprocess.run(
                    [
                        "/usr/bin/ssh", "-4T" if invocation.credentials else "-4nT", "-F", "/dev/null",
                        "-b", target.source_address, "-i", str(invocation.identity),
                        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                        "-o", "PreferredAuthentications=publickey", "-o", "ClearAllForwardings=yes",
                        "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
                        "-o", "UpdateHostKeys=no", "-o", "HostKeyAlgorithms=ssh-ed25519",
                        "-o", f"UserKnownHostsFile={known_hosts}", "-o", f"HostKeyAlias={invocation.system}",
                        "-o", "ConnectTimeout=4", "--", f"{invocation.task.account}@{target.address}", target.task,
                    ],
                    **({"input": invocation.credentials.frame()} if invocation.credentials
                       else {"stdin": subprocess.DEVNULL}),
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                    timeout=100 if invocation.credentials else 8, check=False,
                )
        except subprocess.TimeoutExpired:
            return "ssh-timeout"
        except (OSError, EnrollmentError):
            return "executor-unavailable"
        if result.returncode == 0:
            return "completed"
        return "ssh-connection-or-authentication-failed" if result.returncode == 255 else "task-failed"


class GatewayTargetRegistry:
    """Configure the execution endpoint without modifying the staff policy or grants."""

    def __init__(self, repository: FileRegistry) -> None:
        self._repository = repository

    def configure(self, uid: int, system: str, target: GatewayTarget | None) -> dict:
        """Set a verified target or explicitly disable it; only provider root may do so."""
        if uid != 0:
            raise EnrollmentError("Only provider root can configure a gateway target.")
        system = Policy.identifier(system)
        with self._repository.locked() as state:
            if ProviderRolePolicy.STATE_KEY in state:
                raise EnrollmentError("Use the customer-order target commands in provider-role mode.")
            record = state["systems"].get(system)
            if not record:
                raise EnrollmentError("Unknown registered system.")
            targets = state.setdefault("gateway_targets", {})
            if target is None:
                targets.pop(system, None)
            elif target.task not in state["tasks"].get(system, {}):
                raise EnrollmentError("Register the task on this system before enabling it on the gateway.")
            else:
                targets[system] = asdict(target)
            state["audit"].append({
                "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "category": "task-gateway", "action": "target-set" if target else "target-clear",
                "uid": uid, "actor": "root", "customer": record["customer"], "system": system,
                "result": "allowed", "request_id": uuid4().hex,
                **({"task": target.task} if target else {}),
            })
            self._repository.save(state)
        return {"system": system, "enabled": target is not None}

    def configure_order(self, uid: int, customer: str, task: str, target: GatewayTarget | None,
                        minimum_role: str | None = None) -> dict:
        """Pin or clear one order task and its provider role without importing legacy grants."""
        if uid != 0:
            raise EnrollmentError("Only provider root can configure a gateway target.")
        customer, task = Policy.identifier(customer), Policy.operation(task)
        if ((target is None and minimum_role is not None)
                or (target is not None and (target.task != task or minimum_role not in ProviderRolePolicy.ROLES))):
            raise EnrollmentError("An enabled order target requires a matching task and provider role.")
        with self._repository.locked() as state:
            system = CustomerOrders.resolve(state, customer)
            targets = state.setdefault("order_targets", {}).setdefault(customer, {})
            if target is None:
                targets.pop(task, None)
            elif task not in state["tasks"].get(system, {}):
                raise EnrollmentError("Register the task on this order before enabling it on the gateway.")
            else:
                endpoint = asdict(target)
                if any(
                    existing["target"][key] != endpoint[key]
                    for other, existing in targets.items() if other != task
                    for key in ("address", "source_address", "host_key")
                ):
                    raise EnrollmentError("All tasks for this order must use the same pinned satellite endpoint.")
                targets[task] = {"target": endpoint, "minimum_role": minimum_role}
            state["audit"].append({
                "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "category": "task-gateway", "action": "order-target-set" if target else "order-target-clear",
                "uid": uid, "actor": "root", "customer": customer, "system": system, "task": task,
                "result": "allowed", "request_id": uuid4().hex,
                **({"minimum_role": minimum_role} if target else {}),
            })
            self._repository.save(state)
        return {"customer": customer, "task": task, "enabled": target is not None}


class TaskGateway:
    """Require a current operator policy, record admission, and audit the outcome."""

    OUTCOMES = frozenset({"completed", "ssh-timeout", "executor-unavailable",
                          "ssh-connection-or-authentication-failed", "task-failed"})

    def __init__(self, repository: FileRegistry, directory: IdentityDirectory, executor: TaskExecutor) -> None:
        self._repository = repository
        self._directory = directory
        self._executor = executor

    def process(self, uid: int, operation: str, fields: dict) -> dict:
        """Run one exact task on behalf of the trusted transport's peer UID."""
        event = {"category": "task-gateway", "action": "run", "uid": uid, "request_id": uuid4().hex}
        with self._repository.locked() as state:
            for key in ("customer", "system", "task"):
                value = fields.get(key)
                if isinstance(value, str) and re.fullmatch(r"[a-z0-9_.-]{1,63}", value):
                    event[key] = value
            try:
                required = {"customer", "task"}
                if ProviderRolePolicy.STATE_KEY not in state:
                    required.add("system")
                if ProviderRolePolicy.STATE_KEY in state and "system" in fields:
                    raise EnrollmentError("Use only --customer and --task in provider-role mode.")
                if operation == "run-with-password":
                    required.add("password")
                if operation not in {"run", "run-with-password"} or set(fields) != required:
                    raise EnrollmentError("Unsupported task request.")
                invocation = self._authorize(state, uid, fields, event)
                expected = Task.SECRET_INPUT if operation == "run-with-password" else "none"
                if invocation.task.input_kind != expected:
                    raise EnrollmentError("The task requires a different input protocol.")
                if operation == "run-with-password":
                    invocation = replace(invocation, credentials=OperatorPassword(
                        event["actor"], event["request_id"], fields["password"],
                    ))
            except (EnrollmentError, KeyError, TypeError) as denial:
                reason = (
                    str(denial) if isinstance(denial, EnrollmentError)
                    else "Provider identity or task configuration could not be resolved."
                )
                self._audit(state, event, "denied", reason=reason)
                return {"request_id": event["request_id"], "error": reason}
            self._audit(state, event, "started")
        # Revocation does not cancel an already admitted call. Never lock policy across SSH.
        outcome = self._executor.execute(invocation)
        if outcome not in self.OUTCOMES:
            outcome = "executor-unavailable"
        with self._repository.locked() as state:
            self._audit(state, event, "succeeded" if outcome == "completed" else "failed", outcome=outcome)
        if outcome != "completed":
            return {"request_id": event["request_id"], "error": outcome}
        return {"request_id": event["request_id"], "result": {"system": invocation.system, "task": invocation.target.task}}

    def _audit(self, state: dict, event: dict, result: str, **details: str) -> None:
        state["audit"].append({
            **event, **details, "result": result,
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
        self._repository.save(state)

    def _authorize(self, state: dict, uid: int, fields: dict, event: dict) -> TaskInvocation:
        customer = Policy.identifier(fields["customer"])
        task = Policy.operation(fields["task"])
        actor = self._directory.by_uid(uid)
        if actor.uid == uid:
            event["actor"] = actor.name
        if uid == 0 or actor.uid != uid:
            raise EnrollmentError("A verified non-root provider identity is required.")
        if ProviderRolePolicy.STATE_KEY in state:
            system = CustomerOrders.resolve(state, customer)
            event["system"] = system
            order_task = state.get("order_targets", {}).get(customer, {}).get(task)
            if not order_task:
                raise EnrollmentError("Task is not enabled for this customer order.")
            policy = ProviderRolePolicy(**state[ProviderRolePolicy.STATE_KEY])
            event["role"] = policy.authorize(actor.groups, order_task["minimum_role"])
            configured = order_task["target"]
        else:
            system = Policy.identifier(fields["system"])
            configured = self._legacy_target(state, actor, customer, system, task)
        definition = state["tasks"].get(system, {}).get(task)
        if not definition or not configured:
            raise EnrollmentError("Task is not enabled on the gateway.")
        target = GatewayTarget(**configured)
        approved = Task(**definition)
        if target.task != task or approved.name != task:
            raise EnrollmentError("Task is not enabled on the gateway.")
        return self._invocation(state, event, system, customer, approved, target)

    @staticmethod
    def _legacy_target(state: dict, actor: StaffIdentity, customer: str, system: str,
                       task: str) -> dict | None:
        if OPERATORS not in actor.groups:
            raise EnrollmentError("Enrollment operator role required.")
        staff = state.get("staff_policy", {}).get("customers", {}).get(customer, {}).get(actor.name, {})
        if (staff.get("uid") != actor.uid or task not in staff.get("grants", {}).get(system, [])
                or state["systems"].get(system, {}).get("customer") != customer):
            raise EnrollmentError("Task is not permitted for this customer and satellite.")
        return state.get("gateway_targets", {}).get(system)

    def _invocation(self, state: dict, event: dict, system: str, customer: str,
                    approved: Task, target: GatewayTarget) -> TaskInvocation:
        task = approved.name
        now = datetime.now(timezone.utc)
        grants = [
            grant_id for grant_id, record in state["grants"].items()
            if record["system"] == system and record["task"] == task and record["customer"] == customer
            and record["status"] == "issued" and Policy.timestamp(record["expires_at"]) > now
            and record["grant_id"] == grant_id
        ]
        if len(grants) != 1:
            raise EnrollmentError("No unique current provider key grant for this task.")
        grant_id = Policy.identifier(grants[0])
        event["grant_id"] = grant_id
        identity = self._repository.storage.root / "keys" / customer / system / task / grant_id / "identity"
        return TaskInvocation(system, target, approved, identity)
