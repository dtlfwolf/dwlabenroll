"""Canonical public proofs for the satellite's persistent SSH host key."""

import hashlib
import hmac
import json
import re
from dataclasses import dataclass

from .domain import EnrollmentError, Policy


@dataclass(frozen=True)
class ProductScope:
    """Separately administered provider and product on one enrollment server."""

    provider: str
    product: str

    def __post_init__(self) -> None:
        # A hyphen is the separator in derived POSIX names, not an ID character.
        if (any(not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", value)
                for value in (self.provider, self.product)) or len(self.group("operators")) > 32):
            raise EnrollmentError("Invalid provider/product IDs or derived OS group name is too long.")

    def group(self, role: str) -> str:
        """Return the POSIX name for a product-specific role."""
        return f"{self.provider}-{self.product}-{role}"


class HostProof:
    """Authenticate a public binding without sending the bootstrap secret."""

    URL_PATH = "/_dwlab/enrollment/ssh-host"
    MAX_BYTES = 2048

    @staticmethod
    def validate_secret(secret: str) -> bytes:
        """Decode one centrally issued 256-bit bootstrap secret."""
        if not isinstance(secret, str) or not re.fullmatch(r"[0-9a-f]{64}", secret):
            raise EnrollmentError("Invalid host bootstrap secret.")
        return bytes.fromhex(secret)

    @classmethod
    def issue(cls, scope: ProductScope, customer: str, host_key: str, secret: str) -> dict:
        """Bind the host public key to the product order using a domain-separated MAC."""
        fields = {
            "format": "dwlabenroll-ssh-host-v1", "provider": scope.provider, "product": scope.product,
            "customer": Policy.identifier(customer), "host_key": Policy.public_key(host_key),
        }
        payload = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        return {**fields, "mac": hmac.new(cls.validate_secret(secret), payload, hashlib.sha256).hexdigest()}

    @classmethod
    def verify(cls, proof: dict, scope: ProductScope, customer: str, secret: str) -> str:
        """Return the authenticated key or reject a malformed or cross-order proof."""
        if not isinstance(proof, dict):
            raise EnrollmentError("Invalid satellite host proof.")
        expected = cls.issue(scope, customer, proof.get("host_key"), secret)
        mac = proof.get("mac")
        if (not isinstance(mac, str) or not re.fullmatch(r"[0-9a-f]{64}", mac)
                or set(proof) != set(expected) or not hmac.compare_digest(mac, expected["mac"])
                or any(proof[key] != value for key, value in expected.items() if key != "mac")):
            raise EnrollmentError("Satellite host proof did not authenticate this order.")
        return expected["host_key"]
