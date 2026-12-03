"""Customer-scoped enrollment management using verified provider identities."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import grp
import os
import pwd
import re
from typing import Protocol
from uuid import uuid4

from .domain import EnrollmentError, Policy
from .provider_policy import ProviderRolePolicy
from .storage import FileRegistry


MANAGERS = "dwlab-enroll-managers"
OPERATORS = "dwlab-enroll-operators"


@dataclass(frozen=True)
class StaffIdentity:
    """An OS account and its current directory group memberships."""

    name: str
    uid: int
    groups: frozenset[str]


class IdentityDirectory(Protocol):
    """Resolve the live OS identity, without trusting a caller-supplied role."""

    def by_uid(self, uid: int) -> StaffIdentity: ...

    def by_name(self, name: str) -> StaffIdentity: ...


class SystemIdentityDirectory:
    """Read canonical POSIX users and group membership through NSS."""

    @staticmethod
    def _identity(account: pwd.struct_passwd) -> StaffIdentity:
        group_ids = os.getgrouplist(account.pw_name, account.pw_gid)
        groups = set()
        for gid in group_ids:
            try:
                groups.add(grp.getgrgid(gid).gr_name)
            except KeyError:
                continue
        return StaffIdentity(account.pw_name, account.pw_uid, frozenset(groups))

    def by_uid(self, uid: int) -> StaffIdentity:
        return self._identity(pwd.getpwuid(uid))

    def by_name(self, name: str) -> StaffIdentity:
        account = pwd.getpwnam(name)
        if account.pw_uid == 0 or pwd.getpwuid(account.pw_uid).pw_name != name:
            raise KeyError(name)
        return self._identity(account)


class StaffManagement:
    """Authorize and audit management actions against the locked registry."""

    FIELDS = {
        "manager-set": {"user", "customers"},
        "staff-onboard": {"customer", "user"},
        "staff-offboard": {"customer", "user"},
        "access-grant": {"customer", "user", "system", "task"},
        "access-revoke": {"customer", "user", "system", "task"},
        "access-show": {"customer", "user"},
        "audit-list": {"customer"},
    }

    def __init__(self, repository: FileRegistry, directory: IdentityDirectory) -> None:
        self._repository = repository
        self._directory = directory

    def process(self, uid: int, operation: str, fields: dict) -> dict:
        """Use the trusted transport's UID, never identity claims in fields."""
        request_id = uuid4().hex
        event = {
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "category": "staff-management", "request_id": request_id, "uid": uid,
            "action": operation if operation in self.FIELDS else "unknown",
        }
        with self._repository.locked() as state:
            try:
                for key in ("customer", "user", "system", "task"):
                    value = fields.get(key)
                    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_@.\-]{1,128}", value):
                        event[key] = value
                if operation not in self.FIELDS or set(fields) != self.FIELDS[operation]:
                    raise EnrollmentError("Unsupported management request.")
                actor = StaffIdentity("root", 0, frozenset()) if uid == 0 else self._directory.by_uid(uid)
                if actor.uid == uid:
                    event["actor"] = actor.name
                role_mode = ProviderRolePolicy.STATE_KEY in state
                if role_mode and (uid != 0 or operation != "audit-list"):
                    raise EnrollmentError("Provider-role mode permits only root audit access here.")
                if uid != 0 and (actor.uid != uid or MANAGERS not in actor.groups):
                    raise EnrollmentError("Enrollment manager role required.")
                policy = {} if role_mode else state.setdefault("staff_policy", {"managers": {}, "customers": {}})
                if operation == "manager-set":
                    if actor.uid != 0:
                        raise EnrollmentError("Only the provider administrator can assign manager scopes.")
                    result = self._set_manager(state, policy, fields)
                    event["customers"] = result["customers"]
                else:
                    result = self._manage(state, policy, actor, operation, fields)
                    if "systems" in result:
                        event["systems"] = result["systems"]
            except KeyError:
                error = "Provider account could not be resolved."
            except EnrollmentError as denial:
                error = str(denial)
            else:
                state["audit"].append({**event, "result": "allowed"})
                self._repository.save(state)
                return {"request_id": request_id, "result": result}
            state["audit"].append({**event, "result": "denied", "reason": error})
            self._repository.save(state)
            return {"request_id": request_id, "error": error}

    @staticmethod
    def _user(value: str) -> str:
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.@-]{0,127}", value):
            raise EnrollmentError("Invalid provider account name.")
        return value

    @staticmethod
    def _systems(state: dict, customer: str) -> set[str]:
        return {system for system, record in state["systems"].items() if record["customer"] == customer}

    def _set_manager(self, state: dict, policy: dict, fields: dict) -> dict:
        user = self._user(fields["user"])
        requested = fields["customers"]
        if not isinstance(requested, list) or len(requested) > 100:
            raise EnrollmentError("Expected at most 100 customer identifiers.")
        customers = sorted({Policy.identifier(value) for value in requested})
        if not customers:
            policy["managers"].pop(user, None)
            return {"user": user, "customers": []}
        account = self._directory.by_name(user)
        if account.uid == 0 or MANAGERS not in account.groups:
            raise EnrollmentError("An existing non-root manager-group member is required.")
        if any(not self._systems(state, customer) for customer in customers):
            raise EnrollmentError("Unknown customer in manager scope.")
        policy["managers"][user] = {"uid": account.uid, "customers": customers}
        return {"user": user, "customers": customers}

    def _manage(self, state: dict, policy: dict, actor: StaffIdentity, operation: str, fields: dict) -> dict:
        customer = Policy.identifier(fields["customer"])
        if actor.uid != 0:
            scope = policy["managers"].get(actor.name, {})
            if scope.get("uid") != actor.uid or customer not in scope.get("customers", []):
                raise EnrollmentError("Customer is outside this manager's scope.")
        systems = self._systems(state, customer)
        if not systems:
            raise EnrollmentError("Unknown customer.")
        if operation == "audit-list":
            events = [event for event in state["audit"] if event.get("category") in {"staff-management", "task-gateway"}
                      and event.get("customer") == customer]
            return {"customer": customer, "events": events[-100:]}
        user = self._user(fields["user"])
        staff = policy["customers"].setdefault(customer, {})
        current = staff.get(user)
        if operation != "access-show" and (user == actor.name or (current and current["uid"] == actor.uid)):
            raise EnrollmentError("Managers may not change their own staff access.")
        if operation == "staff-offboard":
            staff.pop(user, None)
            return {"customer": customer, "user": user, "onboarded": False}
        if operation != "staff-onboard" and current is None:
            raise EnrollmentError("Provider account is not onboarded for this customer.")
        if operation == "access-show":
            return self._show(state, customer, user, current, systems)
        if operation in {"staff-onboard", "access-grant"}:
            account = self._directory.by_name(user)
            if account.uid == 0 or account.uid == actor.uid or OPERATORS not in account.groups:
                raise EnrollmentError("An existing non-root operator other than the caller is required.")
            if current and current["uid"] != account.uid:
                raise EnrollmentError("Provider UID changed; offboard the previous identity before onboarding.")
        if operation == "staff-onboard":
            staff.setdefault(user, {"uid": account.uid, "grants": {}})
            return {"customer": customer, "user": user, "onboarded": True}
        return self._change_access(state, current, customer, user, operation, fields, systems)

    @staticmethod
    def _change_access(state: dict, staff: dict, customer: str, user: str, operation: str, fields: dict,
                       systems: set[str]) -> dict:
        task = Policy.operation(fields["task"])
        system = fields["system"]
        selected = sorted(systems) if system == "ALL" else [Policy.identifier(system)]
        if len(selected) > 100:
            raise EnrollmentError("Select at most 100 satellites in a single access change.")
        if not set(selected) <= systems:
            raise EnrollmentError("Satellite is outside the selected customer.")
        if operation == "access-grant" and any(task not in state["tasks"].get(item, {}) for item in selected):
            raise EnrollmentError("Task is not registered on every selected satellite.")
        for item in selected:
            tasks = set(staff["grants"].get(item, []))
            if operation == "access-grant":
                tasks.add(task)
            else:
                tasks.discard(task)
            if tasks:
                staff["grants"][item] = sorted(tasks)
            else:
                staff["grants"].pop(item, None)
        return {"user": user, "customer": customer, "systems": selected, "task": task}

    def _show(self, state: dict, customer: str, user: str, staff: dict, systems: set[str]) -> dict:
        try:
            account = self._directory.by_name(user)
            active = account.uid == staff["uid"] and OPERATORS in account.groups
        except KeyError:
            active = False
        effective = {item: sorted(set(tasks) & set(state["tasks"].get(item, {})))
                     for item, tasks in staff["grants"].items() if active and item in systems}
        return {"user": user, "customer": customer, "operator_active": active, "grants": staff["grants"],
                "effective": {item: tasks for item, tasks in effective.items() if tasks}}
