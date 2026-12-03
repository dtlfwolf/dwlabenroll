"""Prepare a persistent, host-local satellite SSH identity before container startup."""

import argparse
import json
import logging
import os
from pathlib import Path
import subprocess
import tempfile

from .domain import EnrollmentError
from .host_proof import HostProof, ProductScope
from .storage import FileRegistry, PrivateStorage


class SatelliteHostIdentity:
    """Keep the secret outside the image and publish only a signed public proof."""

    def prepare(self, bootstrap: Path, credential_root: Path) -> None:
        """Create the host key once and atomically publish the current public proof."""
        if os.geteuid() != 0:
            raise EnrollmentError("Satellite host identity must be prepared by root.")
        source = PrivateStorage(bootstrap.parent)
        source.validate()
        with source.open_private(bootstrap) as fd:
            data = json.loads(os.read(fd, HostProof.MAX_BYTES + 1))
        if set(data) != {"provider", "product", "customer", "secret"}:
            raise EnrollmentError("Invalid satellite bootstrap file.")
        scope = ProductScope(data["provider"], data["product"])
        HostProof.validate_secret(data["secret"])
        parent = PrivateStorage(credential_root)
        parent.validate()
        home = parent.key_directory("ssh-host")
        storage = PrivateStorage(home)
        key = home / "identity"
        with FileRegistry(storage).locked():
            if not key.exists() and not key.is_symlink():
                with tempfile.TemporaryDirectory(dir=home) as temporary:
                    generated = Path(temporary) / "hostkey"
                    self._keygen("-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(generated))
                    os.replace(generated, key)
                    storage.sync_directory(home)
            with storage.open_private(key):
                host_key = " ".join(self._keygen("-y", "-f", str(key)).stdout.split()[:2])
            proof = HostProof.issue(scope, data["customer"], host_key, data["secret"])
            with tempfile.NamedTemporaryFile(dir=home, mode="w", encoding="ascii", delete=False) as output:
                temporary_path = Path(output.name)
                try:
                    json.dump(proof, output, sort_keys=True)
                    output.flush()
                    os.fsync(output.fileno())
                    os.chmod(temporary_path, 0o644)
                    os.replace(temporary_path, home / "proof.json")
                    storage.sync_directory(home)
                finally:
                    temporary_path.unlink(missing_ok=True)

    @staticmethod
    def _keygen(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["/usr/bin/ssh-keygen", *args], check=True, capture_output=True, text=True,
            stdin=subprocess.DEVNULL, timeout=10,
        )

    def run(self) -> int:
        """Read only paths from argv; do not log keys or proofs."""
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--bootstrap", required=True, type=Path)
        parser.add_argument("--credential-root", required=True, type=Path)
        args = parser.parse_args()
        try:
            self.prepare(args.bootstrap, args.credential_root)
        except (OSError, ValueError, TypeError, EnrollmentError, subprocess.SubprocessError):
            logging.error("MILESTONE FAIL: prepare persistent satellite SSH identity")
            return 1
        print("DW-Lab: MILESTONE PASS: prepared persistent satellite SSH identity")
        return 0
