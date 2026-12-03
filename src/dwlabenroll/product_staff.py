"""Delegated administration of an enrollment product's local staff groups."""

from dataclasses import dataclass
from datetime import datetime, timezone
import grp
from pathlib import Path
import re
import subprocess
from typing import Protocol
from uuid import uuid4

from .domain import EnrollmentError
from .host_proof import ProductScope
from .product_registry import ProductRegistries
from .provider_policy import ProviderRolePolicy
from .staff import IdentityDirectory, StaffIdentity, SystemIdentityDirectory
from .storage import FileRegistry


@dataclass(frozen=True)
class StaffGroup:
    """Canonical local group and its explicit supplementary members."""

    gid: int
    members: frozenset[str]


class GroupMemberships(Protocol):
    """Inspect or modify only explicitly selected local group memberships."""

    def local(self, name: str) -> StaffGroup: ...

    def set(self, group: str, user: str, member: bool) -> None: ...


class StaffChangeError(EnrollmentError):
    """A local group write was attempted but could not be verified."""


class LocalGroupMemberships:
    """Use shadow-utils for locked updates of the OS group databases."""

    def local(self, name: str) -> StaffGroup:
        """Refuse ambiguous or non-local groups and GID aliases."""
        try:
            group = grp.getgrnam(name)
            rows = [
                line.split(":") for line in Path("/etc/group").read_text().splitlines()
                if line.partition(":")[0] == name
            ]
            if (group.gr_gid == 0 or grp.getgrgid(group.gr_gid).gr_name != name
                    or len(rows) != 1 or len(rows[0]) != 4 or int(rows[0][2]) != group.gr_gid):
                raise ValueError
        except (KeyError, OSError, ValueError):
            raise EnrollmentError("Product role groups must be distinct canonical local groups.") from None
        members = frozenset(rows[0][3].split(",")) - {""}
        if members != frozenset(group.gr_mem):
            raise EnrollmentError("Local product group and the live OS directory disagree.")
        return StaffGroup(group.gr_gid, members)

    def set(self, group: str, user: str, member: bool) -> None:
        """Add or remove exactly one named account's supplementary membership."""
        try:
            subprocess.run(
                ["/usr/bin/gpasswd", "--add" if member else "--delete", user, "--", group],
                cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=8, check=True,
            )
        except (OSError, subprocess.SubprocessError):
            raise EnrollmentError("The OS group update failed or timed out; verify membership before retrying.") from None


class ProductStaffManagement:
    """Manage other staff within one product, never root policy or customer consent."""

    FIELDS = {
        "product-staff-grant": {"user", "role"},
        "product-staff-revoke": {"user", "role"},
        "product-staff-show": {"user"},
        "product-staff-audit": set(),
    }

    def __init__(self, repository: FileRegistry, scope: ProductScope, identities: IdentityDirectory,
                 memberships: GroupMemberships) -> None:
        self._repository = repository
        self._scope = scope
        self._identities = identities
        self._memberships = memberships

    def process(self, uid: int, operation: str, fields: dict) -> dict:
        """Authorize with the socket peer UID, and durably log before changing membership."""
        request_id = uuid4().hex
        event = {
            "category": "product-staff-management", "uid": uid, "request_id": request_id,
            "provider": self._scope.provider, "product": self._scope.product,
            "action": operation if operation in self.FIELDS else "unknown",
        }
        with self._repository.locked() as state:
            try:
                actor = StaffIdentity("root", 0, frozenset()) if uid == 0 else self._identities.by_uid(uid)
                if actor.uid == uid:
                    event["actor"] = actor.name
                if uid != 0 and (actor.uid != uid or self._scope.group("managers") not in actor.groups):
                    raise EnrollmentError("Product manager membership is required.")
                if operation not in self.FIELDS or set(fields) != self.FIELDS[operation]:
                    raise EnrollmentError("Unsupported product staff request.")
                groups = self._groups(state)
                if operation == "product-staff-audit":
                    result = {"events": [
                        entry for entry in state["audit"] if entry.get("category") == event["category"]
                    ][-100:]}
                else:
                    result = self._staff(state, event, actor, operation, fields, groups)
            except KeyError:
                return self._denial(state, event, "The OS account or product policy could not be resolved.")
            except StaffChangeError as error:
                self._audit(state, event, "failed", reason=str(error))
                return {"request_id": request_id, "error": str(error)}
            except EnrollmentError as error:
                return self._denial(state, event, str(error))
            self._audit(state, event, "allowed")
        return {"request_id": request_id, "result": result}

    def _groups(self, state: dict) -> dict[str, StaffGroup]:
        names = {role: self._scope.group(role + "s") for role in ProviderRolePolicy.ROLES}
        policy = state.get(ProviderRolePolicy.STATE_KEY)
        if policy != {"operator_group": names["operator"], "admin_group": names["admin"]}:
            raise EnrollmentError("The product's enrollment policy has not been provisioned.")
        groups = {role: self._memberships.local(name) for role, name in names.items()}
        manager = self._memberships.local(self._scope.group("managers"))
        if len({0, manager.gid, *(group.gid for group in groups.values())}) != 4:
            raise EnrollmentError("Product role groups must have distinct non-root GIDs.")
        return groups

    def _staff(self, state: dict, event: dict, actor: StaffIdentity, operation: str, fields: dict,
               groups: dict[str, StaffGroup]) -> dict:
        username = fields["user"]
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.@-]{0,127}", username):
            raise EnrollmentError("Invalid OS account name.")
        account = self._identities.by_name(username)
        if account.uid == 0 or account.name != username:
            raise EnrollmentError("A canonical non-root OS user is required.")
        event.update(user=account.name, target_uid=account.uid)
        roles = [role for role in groups if self._scope.group(role + "s") in account.groups]
        if operation == "product-staff-show":
            return {"user": account.name, "roles": roles}
        role = fields["role"]
        if not isinstance(role, str) or role not in groups:
            raise EnrollmentError("Only operator and admin memberships can be changed here.")
        event["role"] = role
        if account.uid == actor.uid:
            raise EnrollmentError("Managers cannot change their own staff roles.")
        if (role in roles) != (username in groups[role].members):
            raise EnrollmentError("This role is not solely managed as a local supplementary group.")
        member = operation == "product-staff-grant"
        changed = (role in roles) != member
        if changed:
            self._audit(state, event, "started")
            group_name = self._scope.group(role + "s")
            try:
                self._memberships.set(group_name, username, member)
                actual = self._identities.by_name(username)
                local = self._memberships.local(group_name)
                if (actual.uid != account.uid or local.gid != groups[role].gid
                        or (group_name in actual.groups) != member or (username in local.members) != member):
                    raise EnrollmentError("OS group update could not be verified; inspect local membership.")
            except (EnrollmentError, KeyError) as error:
                raise StaffChangeError(
                    "Could not verify the staff change; inspect membership before retrying.",
                ) from error
        return {"user": account.name, "role": role, "member": member, "changed": changed}

    def _audit(self, state: dict, event: dict, result: str, **extra: str) -> None:
        state["audit"].append({
            **event, **extra, "result": result,
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
        self._repository.save(state)

    def _denial(self, state: dict, event: dict, reason: str) -> dict:
        self._audit(state, event, "denied", reason=reason)
        return {"request_id": event["request_id"], "error": reason}


class ProductStaffGateway:
    """Route authenticated staff management to one provisioned product registry."""

    def __init__(self, registries: ProductRegistries) -> None:
        self._registries = registries

    def process(self, uid: int, operation: str, fields: dict) -> dict:
        """Treat provider/product as selection only, not as proof of the caller's role."""
        fields = dict(fields)
        scope = ProductScope(fields.pop("provider", None), fields.pop("product", None))
        return ProductStaffManagement(
            self._registries.open(scope), scope, SystemIdentityDirectory(), LocalGroupMemberships(),
        ).process(uid, operation, fields)
