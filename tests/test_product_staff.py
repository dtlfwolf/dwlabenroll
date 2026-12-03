"""Verify product manager delegation without modifying OS accounts on the test host."""

import json
import subprocess

import pytest

from dwlabenroll.domain import EnrollmentError
from dwlabenroll.host_proof import ProductScope
from dwlabenroll.management import GatewayChannel, ProductStaffChannel
from dwlabenroll.product_registry import ProductRegistries
from dwlabenroll.product_staff import LocalGroupMemberships, ProductStaffGateway, ProductStaffManagement, StaffGroup
from dwlabenroll.provider_policy import ProviderPolicyRegistry, ProviderRolePolicy
from dwlabenroll.staff import StaffIdentity


class Directory:
    """A synthetic OS identity directory and local supplementary group store."""

    def __init__(self):
        self.groups = {
            "dwlab-cmk-managers": (500, {"alice"}),
            "dwlab-cmk-operators": (501, {"alice"}),
            "dwlab-cmk-admins": (502, set()),
            "dwlab-backup-managers": (503, set()),
            "dwlab-backup-operators": (504, set()),
            "dwlab-backup-admins": (505, set()),
        }
        self.names = {1000: "alice", 1001: "bob"}
        self.calls = []
        self.error = None

    def by_uid(self, uid):
        name = self.names[uid]
        return StaffIdentity(name, uid, frozenset(group for group, (_, users) in self.groups.items() if name in users))

    def by_name(self, name):
        for uid, registered in self.names.items():
            if name == registered:
                return self.by_uid(uid)
        raise KeyError(name)

    def local(self, group):
        gid, members = self.groups[group]
        return StaffGroup(gid, frozenset(members))

    def set(self, group, user, member):
        self.calls.append((group, user, member))
        if self.error:
            raise self.error
        users = self.groups[group][1]
        (users.add if member else users.remove)(user)


@pytest.fixture
def staff(tmp_path):
    base = tmp_path / "registry"
    base.mkdir(mode=0o700)
    registries = ProductRegistries(base)
    directory = Directory()
    scope = ProductScope("dwlab", "cmk")
    for product in (scope, ProductScope("dwlab", "backup")):
        repo = registries.open(product, create=True)
        policy = ProviderRolePolicy(product.group("operators"), product.group("admins"))
        ProviderPolicyRegistry(repo).enable(0, policy)
    repo = registries.open(scope)
    return ProductStaffManagement(repo, scope, directory, directory), directory, repo, registries


def test_manager_and_staff_share_an_os_identity(staff):
    service, directory, repository, _ = staff
    fields = {"user": "bob", "role": "admin"}
    assert service.process(1000, "product-staff-show", {"user": "alice"})["result"]["roles"] == ["operator"]
    assert service.process(1000, "product-staff-grant", fields)["result"]["changed"] is True
    assert service.process(1000, "product-staff-grant", fields)["result"]["changed"] is False
    assert service.process(1000, "product-staff-show", {"user": "bob"})["result"]["roles"] == ["admin"]
    revoked = service.process(1000, "product-staff-revoke", fields)
    assert revoked["result"]["member"] is False
    assert directory.calls == [("dwlab-cmk-admins", "bob", True), ("dwlab-cmk-admins", "bob", False)]
    with repository.locked() as state:
        events = [entry for entry in state["audit"] if entry["request_id"] == revoked["request_id"]]
    assert [entry["result"] for entry in events] == ["started", "allowed"]
    assert all(entry["actor"] == "alice" and entry["user"] == "bob" and entry["target_uid"] == 1001
               for entry in events)


@pytest.mark.parametrize(("uid", "fields"), [
    (1001, {"user": "alice", "role": "admin"}),
    (1000, {"user": "alice", "role": "admin"}),
    (1000, {"user": "bob", "role": "manager"}),
    (1000, {"user": "bob", "role": "sudo"}),
    (1000, {"user": "bob", "role": "admin", "actor": "root"}),
    (1000, {"user": "--root", "role": "admin"}),
    (1000, {"user": "root", "role": "admin"}),
])
def test_staff_grants_are_denied_for_escalation_or_forgery(staff, uid, fields):
    service, directory, _, _ = staff
    assert "error" in service.process(uid, "product-staff-grant", fields)
    assert not directory.calls


def test_wrong_product_and_removed_manager_cannot_grant(staff, monkeypatch):
    _, directory, _, registries = staff
    monkeypatch.setattr("dwlabenroll.product_staff.SystemIdentityDirectory", lambda: directory)
    monkeypatch.setattr("dwlabenroll.product_staff.LocalGroupMemberships", lambda: directory)
    gateway = ProductStaffGateway(registries)
    fields = {"provider": "dwlab", "product": "backup", "user": "bob", "role": "operator"}
    assert "error" in gateway.process(1000, "product-staff-grant", fields)
    directory.groups["dwlab-cmk-managers"][1].remove("alice")
    assert "error" in gateway.process(1000, "product-staff-grant", {**fields, "product": "cmk"})
    assert not directory.calls


def test_audit_is_durable_before_the_os_write_and_records_uncertainty(staff, monkeypatch):
    service, directory, repository, _ = staff

    def update(*_args):
        snapshot = json.loads((repository.storage.root / "registry.json").read_text())
        assert snapshot["audit"][-1]["result"] == "started"
        raise EnrollmentError("group update timeout")

    monkeypatch.setattr(directory, "set", update)
    failed = service.process(1000, "product-staff-grant", {"user": "bob", "role": "admin"})
    assert "inspect membership" in failed["error"]
    audit = service.process(1000, "product-staff-audit", {})
    assert audit["result"]["events"][-1]["result"] == "failed"


def test_group_aliases_and_non_supplementary_roles_fail_closed(staff, monkeypatch):
    service, directory, _, _ = staff
    directory.groups["dwlab-cmk-admins"] = (500, set())
    fields = {"user": "bob", "role": "admin"}
    assert "non-root GIDs" in service.process(1000, "product-staff-grant", fields)["error"]
    directory.groups["dwlab-cmk-admins"] = (502, set())
    bob = StaffIdentity("bob", 1001, frozenset({"dwlab-cmk-admins"}))
    monkeypatch.setattr(directory, "by_name", lambda _name: bob)
    assert "supplementary group" in service.process(1000, "product-staff-revoke", fields)["error"]
    assert not directory.calls


def test_os_write_is_bounded_and_manager_socket_does_not_run_tasks(monkeypatch):
    def run(argv, **kwargs):
        assert argv == ["/usr/bin/gpasswd", "--delete", "bob", "--", "dwlab-cmk-operators"]
        assert kwargs["timeout"] == 8
        assert kwargs["stdin"] == subprocess.DEVNULL

    monkeypatch.setattr(subprocess, "run", run)
    LocalGroupMemberships().set("dwlab-cmk-operators", "bob", False)
    channel = ProductStaffChannel(ProductScope("dwlab", "cmk"))
    assert channel.SOCKET == "/run/dwlabenroll-staff-dwlab-cmk-managers.sock"
    assert not channel.OPERATIONS & GatewayChannel.OPERATIONS
