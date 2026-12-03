"""Stage task roles and bind satellite host identities after authenticated VPN events."""

from dataclasses import asdict
from datetime import datetime, timezone
from ipaddress import IPv4Address
from secrets import token_hex
from uuid import uuid4

from .domain import EnrollmentError
from .gateway import GatewayTarget
from .host_proof import HostProof, ProductScope
from .provider_policy import CustomerOrders, ProviderRolePolicy
from .storage import FileRegistry


class OrderOnboarding:
    """Root-only local application service. Never logs bootstrap material."""

    def __init__(self, repository: FileRegistry, scope: ProductScope) -> None:
        self._repository = repository
        self._scope = scope

    @staticmethod
    def _require_root(uid: int) -> None:
        if uid != 0:
            raise EnrollmentError("Only provider root can provision an order.")

    @staticmethod
    def _audit(state: dict, action: str, customer: str, **fields: str) -> None:
        state["audit"].append({
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "category": "task-gateway", "action": action, "uid": 0, "actor": "root",
            "request_id": uuid4().hex, "customer": customer, "result": "allowed", **fields,
        })

    def prepare(self, uid: int, customer: str, tasks: dict[str, str], provider_address: str) -> dict:
        """Store an immutable offer and return its stable private bootstrap material."""
        self._require_root(uid)
        address = str(IPv4Address(provider_address))
        if not tasks or any(role not in ProviderRolePolicy.ROLES for role in tasks.values()):
            raise EnrollmentError("Each offered task needs an explicit provider role.")
        source = IPv4Address(address)
        if source.is_loopback or source.is_unspecified or source.is_multicast or source.is_link_local or source.is_reserved:
            raise EnrollmentError("A provider VPN address is required.")
        with self._repository.locked() as state:
            if ProviderRolePolicy.STATE_KEY not in state:
                raise EnrollmentError("Initialize this product's provider policy first.")
            system = CustomerOrders.resolve(state, customer)
            if not tasks.keys() <= state["tasks"].get(system, {}).keys():
                raise EnrollmentError("Register all offered tasks before staging the order.")
            orders = state.setdefault("host_onboarding", {})
            order = orders.get(customer)
            if order is not None and (order["tasks"] != tasks or order["source_address"] != address):
                raise EnrollmentError("Existing order offer differs; review the migration before changing it.")
            if order is None:
                order = {"tasks": tasks, "source_address": address, "secret": token_hex(32)}
                orders[customer] = order
                self._audit(state, "host-onboarding-prepare", customer)
                self._repository.save(state)
            return {
                "provider": self._scope.provider, "product": self._scope.product, "customer": customer,
                "secret": order["secret"],
            }

    def confirm(self, uid: int, customer: str, address: str, proof: dict) -> dict:
        """Pin the authenticated key, or update only the address of an already pinned order."""
        self._require_root(uid)
        with self._repository.locked() as state:
            CustomerOrders.resolve(state, customer)
            order = state.get("host_onboarding", {}).get(customer)
            if not order:
                raise EnrollmentError("No bootstrap was issued for this order.")
            try:
                host_key = HostProof.verify(proof, self._scope, customer, order["secret"])
                if order.get("host_key", host_key) != host_key:
                    raise EnrollmentError("Satellite host key changed; explicit verified rotation is required.")
                targets = {
                    task: {"minimum_role": role, "target": asdict(
                        GatewayTarget(address, order["source_address"], host_key, task),
                    )}
                    for task, role in order["tasks"].items()
                }
            except (EnrollmentError, ValueError):
                self._audit(state, "host-onboarding-denied", customer)
                state["audit"][-1]["result"] = "denied"
                self._repository.save(state)
                raise
            known_targets = state.setdefault("order_targets", {})
            if known_targets.get(customer) != targets:
                known_targets[customer] = targets
                order["host_key"] = host_key
                self._audit(state, "host-onboarding-confirm", customer, address=address)
                self._repository.save(state)
        return {"customer": customer, "address": address, "verified": True}

    def show(self, uid: int, customer: str) -> dict:
        """Report binding status without disclosing any bootstrap credentials."""
        self._require_root(uid)
        with self._repository.locked() as state:
            CustomerOrders.resolve(state, customer)
            targets = state.get("order_targets", {}).get(customer, {})
            order = state.get("host_onboarding", {}).get(customer, {})
            if not targets or "host_key" not in order:
                return {"customer": customer, "verified": False}
            target = next(iter(targets.values()))["target"]
            return {
                "customer": customer, "verified": True, "host_key": order["host_key"],
                "address": target["address"], "source_address": target["source_address"],
            }
