"""Provider roles and customer-order lookup for enrollment."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import re
from uuid import uuid4

from .domain import EnrollmentError, Policy
from .storage import FileRegistry


@dataclass(frozen=True)
class ProviderRolePolicy:
    """Map two application roles to distinct, root-configured POSIX groups."""

    operator_group: str
    admin_group: str

    OPERATOR = "operator"
    ADMIN = "admin"
    ROLES = (OPERATOR, ADMIN)
    STATE_KEY = "provider_role_policy"

    def __post_init__(self) -> None:
        groups = (self.operator_group, self.admin_group)
        if (any(not isinstance(group, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", group)
                for group in groups) or len(set(groups)) != 2 or "root" in groups):
            raise EnrollmentError("Use two distinct, non-root POSIX role groups.")

    def authorize(self, groups: frozenset[str], minimum_role: str) -> str:
        """Return the verified role, or reject an unassigned task or caller."""
        if minimum_role not in self.ROLES:
            raise EnrollmentError("No valid provider role configured for this task.")
        if self.admin_group in groups:
            return self.ADMIN
        if minimum_role == self.OPERATOR and self.operator_group in groups:
            return self.OPERATOR
        raise EnrollmentError("The provider role does not permit this task.")


class CustomerOrders:
    """Resolve a public order name to exactly one internal system identifier."""

    @staticmethod
    def resolve(state: dict, customer: str) -> str:
        customer = Policy.identifier(customer)
        matches = [system for system, record in state["systems"].items()
                   if record["customer"] == customer]
        if len(matches) != 1:
            raise EnrollmentError("Customer order must identify exactly one registered system.")
        return Policy.identifier(matches[0])


class ProviderPolicyRegistry:
    """Explicitly switch to order-based delegation without importing old grants."""

    def __init__(self, repository: FileRegistry) -> None:
        self._repository = repository

    def enable(self, uid: int, policy: ProviderRolePolicy) -> dict:
        """Activate the configured roles on this registry, as verified root."""
        if uid != 0:
            raise EnrollmentError("Only provider root can configure the provider role policy.")
        definition = asdict(policy)
        with self._repository.locked() as state:
            customers = [record["customer"] for record in state["systems"].values()]
            if len(set(customers)) != len(customers):
                raise EnrollmentError("Cannot enable provider roles: a customer has multiple systems.")
            if state.get(policy.STATE_KEY) != definition:
                # Keep the history but also prevent an older binary from using it after cutover.
                if policy.STATE_KEY not in state:
                    state["legacy_provider_policy"] = {
                        key: state.pop(key) for key in ("staff_policy", "gateway_targets") if key in state
                    }
                state[policy.STATE_KEY] = definition
                state["audit"].append({
                    "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "category": "staff-management", "action": "provider-policy-enable",
                    "uid": uid, "actor": "root", "request_id": uuid4().hex,
                    "result": "allowed", **definition,
                })
                self._repository.save(state)
        return definition
