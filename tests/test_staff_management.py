"""Exercise customer scopes, role separation and accountable policy changes."""

from dataclasses import replace
import os
import socket
from threading import Thread

import pytest

from dwlabenroll.management import ManagementChannel
from dwlabenroll.staff import MANAGERS, OPERATORS, StaffIdentity, StaffManagement
from dwlabenroll.storage import FileRegistry, PrivateStorage


TASK = "cmk.enrollment-check"


class TestDirectory:
    __test__ = False

    def __init__(self):
        self.accounts = {
            "manager": StaffIdentity("manager", 1001, frozenset({MANAGERS, OPERATORS})),
            "othermanager": StaffIdentity("othermanager", 1002, frozenset({MANAGERS})),
            "operator": StaffIdentity("operator", 1003, frozenset({OPERATORS})),
            "unassigned": StaffIdentity("unassigned", 1004, frozenset({MANAGERS})),
        }

    def by_uid(self, uid):
        return next((user for user in self.accounts.values() if user.uid == uid), None) or self.by_name("")

    def by_name(self, name):
        return self.accounts[name]


class PolicyFixture:
    def __init__(self, root):
        root.mkdir(mode=0o700)
        self.store = FileRegistry(PrivateStorage(root))
        self.directory = TestDirectory()
        self.service = StaffManagement(self.store, self.directory)
        self.satellite("a1", "customer-a")
        self.satellite("a2", "customer-a")
        self.satellite("b1", "customer-b")
        assert "result" in self.service.process(0, "manager-set", {"user": "manager", "customers": ["customer-a"]})
        assert "result" in self.service.process(0, "manager-set", {"user": "othermanager", "customers": ["customer-b"]})

    def satellite(self, system, customer, *, has_task=True):
        with self.store.locked() as state:
            state["systems"][system] = {"system": system, "customer": customer}
            state["tasks"][system] = {TASK: {}} if has_task else {}
            self.store.save(state)

    def call(self, operation, *, uid=1001, **fields):
        return self.service.process(uid, operation, {"customer": "customer-a", **fields})

    def onboard(self, user="operator", *, uid=1001):
        return self.call("staff-onboard", uid=uid, user=user)

    def access(self, operation="access-grant", *, user="operator", system="a1", **fields):
        return self.call(operation, user=user, system=system, task=TASK, **fields)


@pytest.fixture
def policy(tmp_path):
    return PolicyFixture(tmp_path / "owner")


def test_onboard_grant_revoke_and_audit(policy):
    assert policy.onboard()["result"]["onboarded"]
    grant = policy.access()
    assert grant["result"]["systems"] == ["a1"]
    assert policy.call("access-show", user="operator")["result"]["effective"] == {"a1": [TASK]}
    revoke = policy.access("access-revoke")
    assert policy.call("access-show", user="operator")["result"]["effective"] == {}
    entries = policy.call("audit-list")["result"]["events"]
    events = {entry["request_id"]: entry for entry in entries}
    assert events[grant["request_id"]]["actor"] == "manager"
    assert events[grant["request_id"]]["uid"] == 1001
    assert events[grant["request_id"]]["systems"] == ["a1"]
    assert events[revoke["request_id"]]["result"] == "allowed"


def test_cross_customer_self_grant_role_and_spoof_are_denied_and_audited(policy):
    assert policy.onboard()["result"]["onboarded"]
    assert policy.onboard("manager", uid=0)["result"]["onboarded"]
    attempts = [
        policy.access(system="b1"),
        policy.access(system="b1", customer="customer-b"),
        policy.access(user="manager", system="ALL"),
        policy.access(uid=1004),
        policy.access(uid=1003),
        policy.access(actor="root"),
        policy.service.process(1001, "manager-set", {"user": "manager", "customers": ["customer-b"]}),
        policy.call("audit-list", uid=1002),
    ]
    assert all("error" in denial and "request_id" in denial for denial in attempts)
    with policy.store.locked() as state:
        denied = {event["request_id"] for event in state["audit"] if event.get("result") == "denied"}
    assert denied == {reply["request_id"] for reply in attempts}
    assert policy.call("access-show", user="manager")["result"]["effective"] == {}
    assert policy.call("access-show", user="operator")["result"]["effective"] == {}


def test_all_is_a_snapshot_and_rejects_partial_task_assignment(policy):
    policy.onboard()
    assert policy.access(system="ALL")["result"]["systems"] == ["a1", "a2"]
    policy.satellite("a3", "customer-a")
    policy.satellite("a4", "customer-a", has_task=False)
    assert "error" in policy.access(system="ALL")
    assert policy.call("access-show", user="operator")["result"]["effective"] == {"a1": [TASK], "a2": [TASK]}


def test_role_removal_uid_change_and_customer_offboard_take_effect(policy):
    policy.onboard()
    policy.access()
    operator = policy.directory.accounts["operator"]
    policy.directory.accounts["operator"] = replace(operator, groups=frozenset())
    assert policy.call("access-show", user="operator")["result"]["effective"] == {}
    policy.directory.accounts["operator"] = replace(operator, uid=2003)
    assert policy.call("access-show", user="operator")["result"]["effective"] == {}
    assert "error" in policy.onboard()
    assert "error" in policy.access()
    assert policy.call("staff-offboard", user="operator")["result"]["onboarded"] is False
    assert policy.onboard()["result"]["onboarded"]
    policy.directory.accounts["manager"] = replace(policy.directory.accounts["manager"], groups=frozenset())
    assert "error" in policy.access()
    assert "error" in policy.call("audit-list")


@pytest.mark.parametrize(("message", "operation"), [
    ({"operation": "audit-list", "fields": {"customer": "customer-a"}}, "audit-list"),
    ({"operation": "audit-list", "fields": {}, "uid": 0}, "unknown"),
    ({"operation": "manager-set", "fields": {"user": "operator", "customers": ["customer-a"]}}, "unknown"),
])
def test_socket_uses_kernel_peer_uid_and_never_offers_bootstrap(message, operation):
    class Recorder:
        def process(self, uid, action, fields):
            return {"uid": uid, "action": action, "fields": fields}

    adapter = ManagementChannel()
    client, server = socket.socketpair()
    with client, server:
        worker = Thread(target=adapter.serve, args=(server, Recorder()))
        worker.start()
        client.sendall(adapter._encode(message))
        result = adapter._receive(client, adapter.RESPONSE_BYTES, adapter.IO_TIMEOUT)
        worker.join(3)
        assert not worker.is_alive()
    assert result["uid"] == os.geteuid()
    assert result["action"] == operation
    if operation == "unknown":
        assert not result["fields"]


def test_oversized_socket_frame_is_denied_and_audited(policy):
    adapter = ManagementChannel()
    client, server = socket.socketpair()
    with client, server:
        worker = Thread(target=adapter.serve, args=(server, policy.service))
        worker.start()
        client.sendall(b"x" * adapter.REQUEST_BYTES + b"\n")
        result = adapter._receive(client, adapter.RESPONSE_BYTES, adapter.IO_TIMEOUT)
        worker.join(3)
        assert not worker.is_alive()
    assert "error" in result
    with policy.store.locked() as state:
        event = state["audit"][-1]
    assert event["request_id"] == result["request_id"]
    assert event["uid"] == os.geteuid() and event["result"] == "denied"
