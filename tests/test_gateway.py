"""Prove that only current scoped operators can dispatch the pinned task."""

import base64
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket
import subprocess

import pytest

from dwlabenroll.domain import EnrollmentError, Task
from dwlabenroll.gateway import GatewayTarget, GatewayTargetRegistry, OpenSshExecutor, TaskGateway
from dwlabenroll.management import GatewayChannel, ManagementChannel
from dwlabenroll.provider_policy import ProviderPolicyRegistry, ProviderRolePolicy
from dwlabenroll.registry import EnrollmentRegistry
from dwlabenroll.staff import MANAGERS, OPERATORS, StaffIdentity, StaffManagement
from dwlabenroll.storage import FileRegistry, OpenSshKeyIssuer, PrivateStorage


TASK = "cmk.enrollment-check"
KEY = "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + bytes(32)).decode()
GRANT = "a" * 32
TARGET = GatewayTarget("10.81.0.2", "10.81.0.1", KEY, TASK)
REQUEST = {"customer": "alpha", "system": "sat-a", "task": TASK}


class GatewayFixture:
    def __init__(self, root):
        self.storage = PrivateStorage(root)
        root.mkdir(mode=0o700)
        self.store = FileRegistry(self.storage)
        self.actor = StaffIdentity("alice", 1003, frozenset({OPERATORS}))
        self.calls = []
        self.outcome = "completed"
        definition = Task(TASK, "dwlab-enroll", "/usr/bin/python3", "/opt/fixture/status")
        with self.store.locked() as state:
            state["systems"]["sat-a"] = {"system": "sat-a", "customer": "alpha"}
            state["tasks"]["sat-a"] = {TASK: asdict(definition)}
            state["grants"][GRANT] = {
                "grant_id": GRANT, **REQUEST, "status": "issued",
                "expires_at": self.deadline(10),
            }
            state["staff_policy"] = {"managers": {}, "customers": {
                "alpha": {"alice": {"uid": 1003, "grants": {"sat-a": [TASK]}}},
            }}
            self.store.save(state)
        GatewayTargetRegistry(self.store).configure(0, "sat-a", TARGET)
        self.gateway = TaskGateway(self.store, self, self)

    @staticmethod
    def deadline(minutes):
        return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def by_uid(self, uid):
        if self.actor.uid != uid:
            raise KeyError(uid)
        return self.actor

    def execute(self, invocation):
        # The audit admission must be durable before execution, with no lock held across SSH.
        with self.store.locked() as state:
            assert state["audit"][-1]["result"] == "started"
        self.calls.append(invocation)
        return self.outcome

    def run(self, **fields):
        return self.gateway.process(self.actor.uid, "run", {**REQUEST, **fields})


@pytest.fixture
def gateway(tmp_path):
    return GatewayFixture(tmp_path / "private")


def test_gateway_pins_target_and_audits_the_actual_operator(gateway):
    reply = gateway.run()
    assert reply["result"] == {"system": "sat-a", "task": TASK}
    invocation, = gateway.calls
    assert invocation.target == TARGET
    assert invocation.identity == gateway.storage.root / "keys" / "alpha" / "sat-a" / TASK / GRANT / "identity"
    with gateway.store.locked() as state:
        events = [event for event in state["audit"] if event["request_id"] == reply["request_id"]]
    assert [event["result"] for event in events] == ["started", "succeeded"]
    assert all(event["uid"] == 1003 and event["actor"] == "alice" and event["grant_id"] == GRANT for event in events)
    assert all(KEY not in str(event) for event in events)


@pytest.mark.parametrize("fields", [
    {"customer": "beta"}, {"system": "sat-b"}, {"task": "other.read"}, {"user": "root"},
    {"address": "10.81.0.3"}, {"command": "anything"}, {"task": "cmk.enrollment-check argument"},
])
def test_wrong_scope_or_extra_fields_are_audited_without_execution(gateway, fields):
    reply = gateway.run(**fields)
    assert "error" in reply
    assert not gateway.calls
    with gateway.store.locked() as state:
        assert state["audit"][-1]["request_id"] == reply["request_id"]
        assert state["audit"][-1]["result"] == "denied"


@pytest.mark.parametrize("reason", ["staff-revoked", "key-revoked", "key-expired", "group-removed", "target-cleared"])
def test_every_call_rechecks_grant_and_current_policy(gateway, reason):
    assert "result" in gateway.run()
    with gateway.store.locked() as state:
        if reason == "staff-revoked":
            del state["staff_policy"]["customers"]["alpha"]["alice"]
        elif reason == "key-revoked":
            state["grants"][GRANT]["status"] = "revoked-central"
        elif reason == "key-expired":
            state["grants"][GRANT]["expires_at"] = gateway.deadline(-10)
        elif reason == "group-removed":
            gateway.actor = replace(gateway.actor, groups=frozenset())
        else:
            del state["gateway_targets"]["sat-a"]
        gateway.store.save(state)
    assert "error" in gateway.run()
    assert len(gateway.calls) == 1


def test_executor_failure_does_not_claim_customer_suspended(gateway):
    gateway.outcome = "ssh-connection-or-authentication-failed"
    reply = gateway.run()
    assert reply["error"] == gateway.outcome
    with gateway.store.locked() as state:
        assert state["audit"][-1]["result"] == "failed"
        assert state["audit"][-1]["outcome"] == gateway.outcome


def test_audit_write_failure_prevents_execution(gateway, monkeypatch):
    def unavailable(_state):
        raise OSError("disk unavailable")

    monkeypatch.setattr(gateway.store, "save", unavailable)
    with pytest.raises(OSError, match="disk unavailable"):
        gateway.run()
    assert not gateway.calls


def test_open_ssh_uses_only_pinned_target_and_rejects_unsafe_identity(gateway, monkeypatch):
    gateway.run()
    invocation, = gateway.calls
    identity = gateway.storage.key_directory("keys", "alpha", "sat-a", TASK, GRANT) / "identity"
    identity.write_bytes(b"fixture")
    identity.chmod(0o600)
    ran = []

    def ssh(arguments, **options):
        assert arguments[0] == "/usr/bin/ssh"
        assert arguments[-3:] == ["--", "dwlab-enroll@10.81.0.2", TASK]
        assert {"StrictHostKeyChecking=yes", "IdentityAgent=none", "ClearAllForwardings=yes"} <= set(arguments)
        assert arguments[arguments.index("-b") + 1] == "10.81.0.1"
        assert arguments[arguments.index("-i") + 1] == str(identity)
        pins = next(value for value in arguments if value.startswith("UserKnownHostsFile=")).split("=", 1)[1]
        assert Path(pins).read_text() == f"sat-a {KEY}\n"
        assert options["stdout"] == options["stderr"] == subprocess.DEVNULL
        ran.append(True)
        return subprocess.CompletedProcess(arguments, 0)

    monkeypatch.setattr(subprocess, "run", ssh)
    assert OpenSshExecutor().execute(invocation) == "completed"
    identity.chmod(0o644)
    assert OpenSshExecutor().execute(invocation) == "executor-unavailable"
    assert ran == [True]


def test_operator_cannot_configure_targets_and_sockets_expose_separate_operations(gateway):
    with pytest.raises(EnrollmentError, match="Only provider root"):
        GatewayTargetRegistry(gateway.store).configure(1003, "sat-a", TARGET)
    assert "run" not in ManagementChannel.OPERATIONS
    assert GatewayChannel.OPERATIONS == {"run", "run-with-password"}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection, pytest.raises(
        EnrollmentError, match="Unix stream",
    ):
        GatewayChannel().serve(connection, gateway.gateway)


def test_typed_gateway_uses_verified_identity_never_persists_secret(gateway):
    secret = "temporary-Gateway-test-only"
    fields = {**REQUEST, "password": secret}
    assert "error" in gateway.gateway.process(1003, "run-with-password", fields)
    with gateway.store.locked() as state:
        state["tasks"]["sat-a"][TASK]["input_kind"] = Task.SECRET_INPUT
        gateway.store.save(state)
    assert "error" in gateway.run()
    assert "error" in gateway.gateway.process(1003, "run-with-password", {**fields, "actor": "bob"})
    reply = gateway.gateway.process(1003, "run-with-password", fields)
    assert "result" in reply
    invocation, = gateway.calls
    assert invocation.credentials.actor == "alice"
    assert invocation.credentials.request_id == reply["request_id"]
    assert secret not in repr(invocation)
    with gateway.store.locked() as state:
        assert secret not in str(state)


def test_typed_gateway_explains_invalid_password_without_executing_or_logging_it(gateway):
    secret = "test-only with spaces"
    with gateway.store.locked() as state:
        state["tasks"]["sat-a"][TASK]["input_kind"] = Task.SECRET_INPUT
        gateway.store.save(state)

    reply = gateway.gateway.process(1003, "run-with-password", {**REQUEST, "password": secret})

    assert reply["error"] == "Temporary password must use printable ASCII characters without spaces."
    assert not gateway.calls
    with gateway.store.locked() as state:
        event = state["audit"][-1]
        assert event["request_id"] == reply["request_id"]
        assert event["result"] == "denied"
        assert event["reason"] == reply["error"]
        assert secret not in str(state)


PROVIDER = ProviderRolePolicy("dwlab-operators", "dwlab-admins")
ORDER_REQUEST = {"customer": "alpha", "task": TASK}
ADMIN_TASK = "monitoring.configure"


def test_provider_roles_apply_across_orders_but_do_not_import_old_grants(gateway):
    targets = GatewayTargetRegistry(gateway.store)
    with gateway.store.locked() as state:
        state["systems"]["sat-b"] = {"system": "sat-b", "customer": "beta"}
        state["tasks"]["sat-b"] = state["tasks"]["sat-a"]
        second_grant = "b" * 32
        state["grants"][second_grant] = {
            **state["grants"][GRANT], "system": "sat-b", "customer": "beta", "grant_id": second_grant,
        }
        gateway.store.save(state)
    targets.configure_order(0, "beta", TASK, replace(TARGET, address="10.81.0.3"), "operator")
    policy = ProviderPolicyRegistry(gateway.store)
    with pytest.raises(EnrollmentError, match="Only provider root"):
        policy.enable(1003, PROVIDER)
    policy.enable(0, PROVIDER)
    assert "error" in gateway.run()
    gateway.actor = replace(gateway.actor, groups=frozenset({PROVIDER.operator_group}))
    assert "error" in gateway.gateway.process(1003, "run", ORDER_REQUEST)
    targets.configure_order(0, "alpha", TASK, TARGET, "operator")
    for customer, system in (("alpha", "sat-a"), ("beta", "sat-b")):
        reply = gateway.gateway.process(1003, "run", {**ORDER_REQUEST, "customer": customer})
        assert reply["result"]["system"] == system
    with gateway.store.locked() as state:
        assert state["audit"][-1]["role"] == "operator"
        assert "staff_policy" not in state and "gateway_targets" not in state
        archived = state["legacy_provider_policy"]["staff_policy"]
        assert archived["customers"]["alpha"]["alice"]["uid"] == 1003
    assert [call.system for call in gateway.calls] == ["sat-a", "sat-b"]


def test_task_roles_and_grants_are_rechecked_and_remain_separate(gateway):
    registry = EnrollmentRegistry(gateway.store, OpenSshKeyIssuer(gateway.storage))
    registry.register_task("sat-a", Task(ADMIN_TASK, "dwlab-enroll", "/usr/bin/python3", "/opt/fixture/configure"))
    targets = GatewayTargetRegistry(gateway.store)
    targets.configure_order(0, "alpha", TASK, TARGET, "operator")
    admin_target = replace(TARGET, task=ADMIN_TASK)
    with pytest.raises(EnrollmentError, match="same pinned satellite"):
        targets.configure_order(0, "alpha", ADMIN_TASK, replace(admin_target, address="10.81.0.3"), "admin")
    targets.configure_order(0, "alpha", ADMIN_TASK, admin_target, "admin")
    ProviderPolicyRegistry(gateway.store).enable(0, PROVIDER)
    request = {**ORDER_REQUEST, "task": ADMIN_TASK}
    gateway.actor = replace(gateway.actor, groups=frozenset({PROVIDER.operator_group}))
    assert "role does not permit" in gateway.gateway.process(1003, "run", request)["error"]
    gateway.actor = replace(gateway.actor, groups=frozenset({PROVIDER.admin_group}))
    assert "result" in gateway.gateway.process(1003, "run", ORDER_REQUEST)
    assert "No unique current" in gateway.gateway.process(1003, "run", request)["error"]
    second_grant = "b" * 32
    with gateway.store.locked() as state:
        state["grants"][second_grant] = {**state["grants"][GRANT], "task": ADMIN_TASK, "grant_id": second_grant}
        gateway.store.save(state)
    assert "result" in gateway.gateway.process(1003, "run", request)
    with gateway.store.locked() as state:
        assert state["audit"][-1]["role"] == "admin"
    targets.configure_order(0, "alpha", ADMIN_TASK, None)
    assert "not enabled" in gateway.gateway.process(1003, "run", request)["error"]
    assert "result" in gateway.gateway.process(1003, "run", ORDER_REQUEST)
    gateway.actor = replace(gateway.actor, groups=frozenset())
    assert "role does not permit" in gateway.gateway.process(1003, "run", ORDER_REQUEST)["error"]
    assert len(gateway.calls) == 3


@pytest.mark.parametrize("extra", [{"system": "sat-a"}, {"role": "admin"}, {"actor": "bob"}, {"user": "bob"}])
def test_order_requests_cannot_supply_a_system_role_or_other_identity(gateway, extra):
    GatewayTargetRegistry(gateway.store).configure_order(0, "alpha", TASK, TARGET, "operator")
    ProviderPolicyRegistry(gateway.store).enable(0, PROVIDER)
    gateway.actor = replace(gateway.actor, groups=frozenset({PROVIDER.admin_group}))
    assert "error" in gateway.gateway.process(1003, "run", {**ORDER_REQUEST, **extra})
    assert not gateway.calls


def test_provider_roles_do_not_delegate_administration(gateway):
    targets = GatewayTargetRegistry(gateway.store)
    ProviderPolicyRegistry(gateway.store).enable(0, PROVIDER)
    gateway.actor = replace(gateway.actor, groups=frozenset({PROVIDER.admin_group, MANAGERS}))
    with pytest.raises(EnrollmentError, match="Only provider root"):
        targets.configure_order(1003, "alpha", TASK, TARGET, "operator")
    with pytest.raises(EnrollmentError, match="customer-order target commands"):
        targets.configure(0, "sat-a", TARGET)
    staff = StaffManagement(gateway.store, gateway)
    assert "error" in staff.process(1003, "staff-onboard", {"customer": "alpha", "user": "bob"})
    assert "error" in staff.process(0, "manager-set", {"user": "bob", "customers": ["alpha"]})
    reply = staff.process(0, "audit-list", {"customer": "alpha"})
    assert any(event.get("actor") == "alice" and event["result"] == "denied"
               for event in reply["result"]["events"])


def test_cutover_requires_unambiguous_orders_and_preserves_existing_identity(gateway):
    registry = EnrollmentRegistry(gateway.store, OpenSshKeyIssuer(gateway.storage))
    assert registry.register_customer("alpha")["system"] == "sat-a"
    assert registry.register_customer("beta")["system"] == "beta"
    policy = ProviderPolicyRegistry(gateway.store)
    registry.register_system("another", "alpha")
    with pytest.raises(EnrollmentError, match="multiple systems"):
        policy.enable(0, PROVIDER)
    assert "result" in gateway.run()
    with gateway.store.locked() as state:
        del state["systems"]["another"]
        gateway.store.save(state)
    policy.enable(0, PROVIDER)
    with pytest.raises(EnrollmentError, match="already has a registered system"):
        registry.register_system("another", "alpha")
    assert registry.system_for_customer("alpha") == "sat-a"
