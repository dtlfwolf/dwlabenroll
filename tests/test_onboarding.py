"""Verify product isolation and authentication before a satellite becomes a target."""

import base64
import json
import os

import pytest

from dwlabenroll.cli import RegistryCli
from dwlabenroll.domain import EnrollmentError, Task
from dwlabenroll.host_proof import HostProof, ProductScope
from dwlabenroll.onboarding import OrderOnboarding
from dwlabenroll.product_registry import ProductRegistries
from dwlabenroll.provider_policy import ProviderPolicyRegistry, ProviderRolePolicy
from dwlabenroll.registry import EnrollmentRegistry
from dwlabenroll.satellite_identity import SatelliteHostIdentity
from dwlabenroll.storage import OpenSshKeyIssuer


CUSTOMER = "tcom"
TASK = "site.status"


def test_product_manager_group_is_advertised_but_not_authorized(capsys):
    assert RegistryCli().run(["--provider", "example", "--product", "cmk", "product-groups"]) == 0
    groups = json.loads(capsys.readouterr().out)
    assert groups == {
        "operator_group": "example-cmk-operators",
        "admin_group": "example-cmk-admins",
        "manager_group": "example-cmk-managers",
    }
    policy = ProviderRolePolicy(groups["operator_group"], groups["admin_group"])
    for role in ProviderRolePolicy.ROLES:
        with pytest.raises(EnrollmentError, match="role does not permit"):
            policy.authorize(frozenset({groups["manager_group"]}), role)


def public_key(value: int) -> str:
    return "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + bytes([value] * 32)).decode()


@pytest.fixture
def products(tmp_path):
    base = tmp_path / "registry"
    base.mkdir(mode=0o700)
    return ProductRegistries(base)


def initialize(products, product):
    scope = ProductScope("dwlab", product)
    repo = products.open(scope, create=True)
    policy = ProviderRolePolicy(scope.group("operators"), scope.group("admins"))
    ProviderPolicyRegistry(repo).enable(0, policy)
    registry = EnrollmentRegistry(repo, OpenSshKeyIssuer(repo.storage))
    registry.register_customer(CUSTOMER)
    registry.register_task(CUSTOMER, Task(TASK, "satellite", "/usr/bin/python3", "/opt/fixture/status"))
    return scope, repo, OrderOnboarding(repo, scope)


def test_source_binding_and_task_role_are_prepared_but_not_activated(products):
    scope, repo, onboarding = initialize(products, "cmk")
    with pytest.raises(EnrollmentError, match="provider root"):
        onboarding.prepare(1000, CUSTOMER, {TASK: "operator"}, "10.8.9.1")
    data = onboarding.prepare(0, CUSTOMER, {TASK: "operator"}, "10.8.9.1")
    assert data == onboarding.prepare(0, CUSTOMER, {TASK: "operator"}, "10.8.9.1")
    assert onboarding.show(0, CUSTOMER) == {"customer": CUSTOMER, "verified": False}
    proof = HostProof.issue(scope, CUSTOMER, public_key(1), data["secret"])
    with pytest.raises(EnrollmentError, match="provider root"):
        onboarding.confirm(1000, CUSTOMER, "10.8.9.2", proof)
    with pytest.raises(EnrollmentError, match="did not authenticate"):
        onboarding.confirm(0, CUSTOMER, "10.8.9.2", {**proof, "host_key": public_key(2)})
    assert onboarding.confirm(0, CUSTOMER, "10.8.9.2", proof)["verified"]
    assert onboarding.confirm(0, CUSTOMER, "10.8.9.3", proof)["verified"]
    with pytest.raises(EnrollmentError, match="host key changed"):
        onboarding.confirm(0, CUSTOMER, "10.8.9.4", HostProof.issue(scope, CUSTOMER, public_key(2), data["secret"]))
    with repo.locked() as state:
        target = state["order_targets"][CUSTOMER][TASK]
        assert target["minimum_role"] == "operator"
        assert target["target"]["address"] == "10.8.9.3"
        assert target["target"]["host_key"] == public_key(1)
        assert data["secret"] not in str(state["audit"])
    assert data["secret"] not in str(onboarding.show(0, CUSTOMER))


def test_same_customer_does_not_share_products_roles_or_host_proofs(products):
    cmk, _, cmk_order = initialize(products, "cmk")
    backup, _, backup_order = initialize(products, "backup")
    cmk_bootstrap = cmk_order.prepare(0, CUSTOMER, {TASK: "admin"}, "10.8.9.1")
    backup_bootstrap = backup_order.prepare(0, CUSTOMER, {TASK: "operator"}, "10.8.9.1")
    assert cmk_bootstrap["secret"] != backup_bootstrap["secret"]
    proof = HostProof.issue(cmk, CUSTOMER, public_key(1), cmk_bootstrap["secret"])
    with pytest.raises(EnrollmentError, match="did not authenticate"):
        backup_order.confirm(0, CUSTOMER, "10.8.9.2", {**proof, "product": "backup"})
    assert backup_order.show(0, CUSTOMER)["verified"] is False
    with pytest.raises(EnrollmentError, match="role does not permit"):
        ProviderRolePolicy(backup.group("operators"), backup.group("admins")).authorize(
            frozenset({cmk.group("admins")}), "operator",
        )


def test_satellite_generates_host_key_once_and_does_not_publish_secret(tmp_path, monkeypatch):
    import dwlabenroll.satellite_identity as module

    bootstrap_dir = tmp_path / "bootstrap"
    bootstrap_dir.mkdir(mode=0o700)
    bootstrap = bootstrap_dir / "identity.json"
    scope = ProductScope("dwlab", "cmk")
    secret = "a" * 64
    bootstrap.write_text(json.dumps({
        "provider": scope.provider, "product": scope.product, "customer": CUSTOMER, "secret": secret,
    }))
    bootstrap.chmod(0o600)
    credentials = tmp_path / "credentials"
    credentials.mkdir(mode=0o700)
    monkeypatch.setattr(module, "os", type("RootOS", (), {
        "geteuid": staticmethod(lambda: 0), "replace": staticmethod(os.replace),
        "read": staticmethod(os.read), "fsync": staticmethod(os.fsync), "chmod": staticmethod(os.chmod),
    }))
    service = SatelliteHostIdentity()
    service.prepare(bootstrap, credentials)
    identity = credentials / "ssh-host" / "identity"
    proof_file = identity.with_name("proof.json")
    original = identity.read_bytes()
    service.prepare(bootstrap, credentials)
    assert identity.read_bytes() == original
    assert identity.stat().st_mode & 0o777 == 0o600
    proof = proof_file.read_text()
    assert HostProof.verify(json.loads(proof), scope, CUSTOMER, secret).startswith("ssh-ed25519 ")
    assert secret not in proof
