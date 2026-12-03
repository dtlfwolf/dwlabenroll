"""Application services for system, task and key-grant management."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import os
from typing import Callable, Protocol
from uuid import uuid4

from .domain import EnrollmentError, Policy, Task
from .provider_policy import CustomerOrders, ProviderRolePolicy
from .storage import FileRegistry


class KeyIssuer(Protocol):
    """Persist a key and return its public half."""

    def issue(self, hierarchy: tuple[str, str, str, str]) -> str: ...


class EnrollmentRegistry:
    """Operate a private local registry using the caller's OS identity."""

    def __init__(
        self, repository: FileRegistry, issuer: KeyIssuer,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._repository = repository
        self._issuer = issuer
        self._clock = clock

    def _audit(self, state: dict, action: str, **target: str) -> None:
        state["audit"].append({
            "at": self._clock().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "uid": os.geteuid(),
            "action": action,
            **target,
        })

    def register_system(self, system: str, customer: str) -> dict:
        """Register a stable system name and immutable customer binding."""
        system, customer = Policy.identifier(system), Policy.identifier(customer)
        with self._repository.locked() as state:
            return self._register_system(state, system, customer)

    def register_customer(self, customer: str) -> dict:
        """Register a new order by name or retain its existing system binding."""
        customer = Policy.identifier(customer)
        with self._repository.locked() as state:
            if any(record["customer"] == customer for record in state["systems"].values()):
                return dict(state["systems"][CustomerOrders.resolve(state, customer)])
            return self._register_system(state, customer, customer)

    def _register_system(self, state: dict, system: str, customer: str) -> dict:
        definition = {"system": system, "customer": customer}
        previous = state["systems"].get(system)
        if previous is not None and previous != definition:
            raise EnrollmentError("The system already belongs to a different customer.")
        if previous is None:
            if ProviderRolePolicy.STATE_KEY in state and any(
                record["customer"] == customer for record in state["systems"].values()
            ):
                raise EnrollmentError("This customer order already has a registered system.")
            state["systems"][system] = definition
            self._audit(state, "register-system", system=system, customer=customer)
            self._repository.save(state)
        return definition

    def system_for_customer(self, customer: str) -> str:
        """Resolve a standalone command's order name without changing existing keys."""
        with self._repository.locked() as state:
            return CustomerOrders.resolve(state, customer)

    def register_task(self, system: str, task: Task) -> dict:
        """Approve an immutable task definition on a registered system."""
        system = Policy.identifier(system)
        definition = asdict(task)
        with self._repository.locked() as state:
            if system not in state["systems"]:
                raise EnrollmentError("Unknown system.")
            tasks = state["tasks"].setdefault(system, {})
            previous = tasks.get(task.name)
            if previous is not None and Task(**previous) != task:
                raise EnrollmentError(
                    "Task already defined under this name; existing key authorizations are unchanged."
                )
            if previous is None:
                tasks[task.name] = definition
                self._audit(state, "register-task", system=system, task=task.name)
                self._repository.save(state)
        return {"system": system, **definition}

    def systems(self) -> list[dict]:
        """List registered systems in stable identifier order."""
        with self._repository.locked() as state:
            return [dict(system) for _, system in sorted(state["systems"].items())]

    def tasks(self, system: str) -> list[dict]:
        """List approved tasks for a specific registered system."""
        system = Policy.identifier(system)
        with self._repository.locked() as state:
            if system not in state["systems"]:
                raise EnrollmentError("Unknown system.")
            tasks = state["tasks"].get(system, {})
            return [{"system": system, **task} for _, task in sorted(tasks.items())]

    def issue(self, system: str, task: str, request_id: str, expires_at: str) -> dict:
        """Issue a time-limited grant or return the same active grant on retry."""
        system, task = Policy.identifier(system), Policy.operation(task)
        request_id = Policy.identifier(request_id)
        expiry = Policy.timestamp(expires_at)
        with self._repository.locked() as state:
            now = self._clock()
            if not now < expiry <= now + timedelta(days=30):
                raise EnrollmentError("Expiry must be in the next 30 days.")
            definition = state["tasks"].get(system, {}).get(task)
            if definition is None:
                raise EnrollmentError("The task is not approved on that system.")
            approved = Task(**definition)
            for record in state["grants"].values():
                if record["request_id"] == request_id:
                    if (record["system"], record["task"], record["expires_at"]) != (system, task, expires_at):
                        raise EnrollmentError("Request ID was already used with different parameters.")
                    if record["status"] != "issued":
                        raise EnrollmentError("The existing grant was revoked centrally.")
                    return self._public_grant(record, approved)
            if any(
                (r["system"], r["task"]) == (system, task) and Policy.timestamp(r["expires_at"]) > now
                for r in state["grants"].values()
            ):
                raise EnrollmentError("An unexpired grant exists; its target authorization may still be active.")

            grant_id = uuid4().hex
            customer = state["systems"][system]["customer"]
            key = Policy.public_key(self._issuer.issue((customer, system, task, grant_id)))
            record = {
                "grant_id": grant_id, "system": system, "customer": customer, "task": task,
                "request_id": request_id, "expires_at": expires_at, "public_key": key,
                "status": "issued",
            }
            result = self._public_grant(record, approved)
            state["grants"][grant_id] = record
            self._audit(state, "issue-grant", system=system, task=task, grant_id=grant_id)
            self._repository.save(state)
            return result

    @staticmethod
    def _public_grant(record: dict, task: Task) -> dict:
        return {
            **record,
            "account": task.account,
            "authorized_keys": task.authorization(
                record["public_key"], record["expires_at"], record["grant_id"]
            ),
        }

    def grants(self, system: str) -> list[dict]:
        """List grant metadata, including central revocation, for one system."""
        system = Policy.identifier(system)
        with self._repository.locked() as state:
            if system not in state["systems"]:
                raise EnrollmentError("Unknown system.")
            now = self._clock()
            return [
                {
                    **record,
                    "expired": Policy.timestamp(record["expires_at"]) <= now,
                    "target_removal_verified": False,
                }
                for record in state["grants"].values() if record["system"] == system
            ]

    def revoke(self, grant_id: str) -> dict:
        """Record central revocation without claiming a target-side change."""
        grant_id = Policy.identifier(grant_id)
        with self._repository.locked() as state:
            record = state["grants"].get(grant_id)
            if record is None:
                raise EnrollmentError("Unknown grant.")
            if record["status"] != "revoked-central":
                record["status"] = "revoked-central"
                self._audit(state, "revoke-grant", grant_id=grant_id, system=record["system"], task=record["task"])
                self._repository.save(state)
            return {**record, "target_removal_verified": False}
