"""Test public registry operations and their filesystem boundary."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import stat
from types import SimpleNamespace

import pytest

from dwlabenroll.cli import RegistryCli
from dwlabenroll.domain import EnrollmentError, Task
from dwlabenroll.management import GatewayChannel
from dwlabenroll.registry import EnrollmentRegistry
from dwlabenroll.storage import FileRegistry, OpenSshKeyIssuer, PrivateStorage


class Clock:
    def __init__(self):
        self.now = datetime(2026, 11, 27, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


@pytest.fixture
def approved(tmp_path):
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    storage = PrivateStorage(root)
    clock = Clock()
    registry = EnrollmentRegistry(FileRegistry(storage), OpenSshKeyIssuer(storage), clock)
    task = Task("backup.status", "managed", "/opt/dwlabenroll/bin/python3", "/opt/backup/status")
    registry.register_system("site-one", "customer-one")
    registry.register_task("site-one", task)
    return registry, root, clock


def test_issuance_retry_public_only_and_private_key_hierarchy(approved):
    registry, root, _ = approved
    args = ("site-one", "backup.status", "request-one", "2026-11-28T00:00:00Z")
    grant = registry.issue(*args)
    assert grant == registry.issue(*args)
    assert grant["public_key"].startswith("ssh-ed25519 ")
    assert grant["account"] == "managed"
    assert grant["authorized_keys"].startswith('restrict,expiry-time="20261128000000Z",')
    assert f'{grant["grant_id"]} backup.status managed /opt/backup/status"' in grant["authorized_keys"]
    identity = root / "keys/customer-one/site-one/backup.status" / grant["grant_id"] / "identity"
    assert stat.S_IMODE(identity.stat().st_mode) == 0o600
    assert stat.S_IMODE(identity.parent.stat().st_mode) == 0o700
    metadata = (root / "registry.json").read_text()
    assert "PRIVATE KEY" not in metadata and "PRIVATE KEY" not in json.dumps(grant)
    assert [e["action"] for e in json.loads(metadata)["audit"]] == [
        "register-system", "register-task", "issue-grant",
    ]
    with pytest.raises(EnrollmentError, match="different parameters"):
        registry.issue(*args[:3], "2026-11-29T00:00:00Z")


def test_revocation_does_not_claim_removal_or_allow_early_reissue(approved):
    registry, _, clock = approved
    expiry = "2026-11-28T00:00:00Z"
    grant = registry.issue("site-one", "backup.status", "request-one", expiry)
    status = registry.revoke(grant["grant_id"])
    assert status["status"] == "revoked-central"
    assert status["target_removal_verified"] is False
    with pytest.raises(EnrollmentError, match="revoked"):
        registry.issue("site-one", "backup.status", "request-one", expiry)
    with pytest.raises(EnrollmentError, match="unexpired"):
        registry.issue("site-one", "backup.status", "request-two", expiry)
    clock.now += timedelta(days=1)
    assert registry.grants("site-one")[0]["expired"] is True
    renewal = registry.issue("site-one", "backup.status", "request-two", "2026-11-29T00:00:00Z")
    assert renewal["public_key"] != grant["public_key"]


def test_grant_cannot_cross_system_and_task_binding_cannot_be_replaced(approved):
    registry, _, _ = approved
    registry.register_system("site-two", "customer-two")
    with pytest.raises(EnrollmentError, match="not approved"):
        registry.issue("site-two", "backup.status", "request-one", "2026-11-28T00:00:00Z")
    with pytest.raises(EnrollmentError, match="different customer"):
        registry.register_system("site-one", "customer-two")
    with pytest.raises(EnrollmentError, match="already defined"):
        registry.register_task("site-one", Task("backup.status", "other", "/usr/bin/python3", "/opt/backup/status"))


@pytest.mark.parametrize("path", ["/bin/sh -c", "/etc/../bin/sh", "relative", "/bin/task\nfoo", '/bin/"foo'])
def test_command_paths_cannot_be_shell_expressions(path):
    with pytest.raises(EnrollmentError):
        Task("backup.status", "managed", "/usr/bin/python3", path)


def test_storage_refuses_unsafe_directory_and_file(approved, capsys):
    registry, root, _ = approved
    root.chmod(0o755)
    with pytest.raises(EnrollmentError, match="0700"):
        registry.grants("site-one")
    root.chmod(0o700)
    (root / "registry.json").chmod(0o644)
    assert RegistryCli().run(["--state-dir", str(root), "grant-list", "--system", "site-one"]) == 1
    assert not capsys.readouterr().out


def test_symlink_cannot_be_used_for_registry(approved):
    _, root, _ = approved
    entry = root / "registry.json"
    entry.rename(root / "other")
    entry.symlink_to(Path("other"))
    with pytest.raises(OSError):
        with FileRegistry(PrivateStorage(root)).locked():
            pytest.fail("Unexpectedly followed the registry symlink")


def test_public_cli_lifecycle(tmp_path, capsys):
    root = tmp_path / "state"
    root.mkdir(mode=0o700)
    prefix = ["--state-dir", str(root)]
    cli = RegistryCli()
    assert cli.run(prefix + ["system-register", "--system", "site", "--customer", "test"]) == 0
    capsys.readouterr()
    assert cli.run(prefix + ["system-list"]) == 0
    assert json.loads(capsys.readouterr().out) == [{"system": "site", "customer": "test"}]
    assert cli.run(prefix + ["task-register", "--system", "site", "--task", "test.status",
                             "--account", "managed", "--python", "/usr/bin/python3",
                             "--handler", "/opt/fixture/status"]) == 0
    capsys.readouterr()
    assert cli.run(prefix + ["task-list", "--system", "site"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["name"] == "test.status"
    expiry = datetime.now(timezone.utc) + timedelta(hours=1)
    assert cli.run(prefix + ["grant-issue", "--system", "site", "--task", "test.status",
                             "--request-id", "req", "--expires-at",
                             expiry.strftime("%Y-%m-%dT%H:%M:%SZ")]) == 0
    grant = json.loads(capsys.readouterr().out)
    assert cli.run(prefix + ["grant-revoke", "--grant-id", grant["grant_id"]]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "revoked-central"
    assert cli.run(prefix + ["grant-list", "--system", "site"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["target_removal_verified"] is False


def test_customer_cli_resolves_existing_order_without_needing_system_id(approved, capsys):
    _, root, _ = approved
    prefix = ["--state-dir", str(root)]
    cli = RegistryCli()
    assert cli.run(prefix + ["customer-register", "--customer", "customer-one"]) == 0
    assert json.loads(capsys.readouterr().out) == {"system": "site-one", "customer": "customer-one"}
    assert cli.run(prefix + ["task-list", "--customer", "customer-one"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["name"] == "backup.status"


def test_provider_policy_cli_requires_root_and_distinct_existing_groups(approved, monkeypatch, capsys):
    from dwlabenroll import cli as module

    _, root, _ = approved
    prefix = ["--state-dir", str(root)]
    args = prefix + ["provider-policy-enable", "--operator-group", "role-ops", "--admin-group", "role-adm"]
    cli = RegistryCli()
    monkeypatch.setattr(module, "os", SimpleNamespace(geteuid=lambda: 1000))
    assert cli.run(args) == 1
    monkeypatch.setattr(module, "os", SimpleNamespace(geteuid=lambda: 0))
    groups = {"role-ops": SimpleNamespace(gr_gid=1200)}
    monkeypatch.setattr(module, "grp", SimpleNamespace(getgrnam=groups.__getitem__))
    assert cli.run(args) == 1
    groups["role-adm"] = SimpleNamespace(gr_gid=1200)
    assert cli.run(args) == 1
    groups["role-adm"] = SimpleNamespace(gr_gid=1201)
    assert cli.run(args) == 0
    assert json.loads(capsys.readouterr().out) == {"operator_group": "role-ops", "admin_group": "role-adm"}


def test_customer_task_cli_sends_only_customer_and_task(monkeypatch, capsys):
    def request(self, operation, fields):
        assert operation == "run"
        assert fields == {"customer": "tcom", "task": "monitoring.status"}
        return {"result": {"task": fields["task"]}}

    monkeypatch.setattr(GatewayChannel, "request", request)
    assert RegistryCli().run(["run", "--customer", "tcom", "--task", "monitoring.status"]) == 0
    assert json.loads(capsys.readouterr().out)["result"]["task"] == "monitoring.status"
