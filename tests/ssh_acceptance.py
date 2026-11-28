"""Exercise the installed dispatcher against an isolated loopback sshd."""

import argparse
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
import tempfile
import time

from dwlabenroll.domain import Task
from dwlabenroll.registry import EnrollmentRegistry
from dwlabenroll.storage import FileRegistry, OpenSshKeyIssuer, PrivateStorage


class SshAcceptance:
    """Use only private temporary SSH files, with no system service changes."""

    def __init__(self, root: Path, account: str) -> None:
        self.root, self.account = root, account
        root.chmod(0o755)
        self.authorization = root / "authorized"
        self.authorization.touch(mode=0o644)
        self.known_hosts = root / "known_hosts"
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            self.port = listener.getsockname()[1]

    def _configure(self) -> Path:
        hostkey = self.root / "hostkey"
        subprocess.run(
            ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(hostkey)],
            check=True,
        )
        public = hostkey.with_suffix(".pub").read_text().split()[:2]
        self.known_hosts.write_text(f"[127.0.0.1]:{self.port} {' '.join(public)}\n")
        cfg = self.root / "sshd_config"
        cfg.write_text(
            f"Port {self.port}\nListenAddress 127.0.0.1\nAddressFamily inet\n"
            f"HostKey {hostkey}\nPidFile {self.root / 'pid'}\n"
            f"AuthorizedKeysFile {self.authorization}\nAllowUsers {self.account}\n"
            "AuthenticationMethods publickey\nPubkeyAuthentication yes\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            "PermitRootLogin no\nPermitUserEnvironment no\nUsePAM yes\n"
            "StrictModes yes\nLogLevel VERBOSE\n"
        )
        return cfg

    def _connection(self, identity: Path, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["/usr/bin/ssh", "-F", "/dev/null", "-p", str(self.port),
             "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
             "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={self.known_hosts}",
             "-o", "GlobalKnownHostsFile=/dev/null", "-i", str(identity),
             *args, f"{self.account}@127.0.0.1"],
            capture_output=True, text=True, timeout=10,
        )

    def _task(self, identity: Path, command: str) -> subprocess.CompletedProcess:
        return self._connection(identity, "-o", f"RemoteCommand={command}") if command else self._connection(identity)

    def _issue(self, registry: EnrollmentRegistry, system: str, request: str, seconds: int):
        end = datetime.now(timezone.utc) + timedelta(seconds=seconds)
        grant = registry.issue(system, "fixture.status", request, end.strftime("%Y-%m-%dT%H:%M:%SZ"))
        key = self.root / f"registry/keys/test/{system}/fixture.status" / grant["grant_id"] / "identity"
        return grant, key, end

    def _verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dwlabenroll-handler-", dir="/var/tmp") as directory:
            target = Path(directory)
            target.chmod(0o755)
            self._verify_handler(target / "status")

    def _verify_handler(self, handler: Path) -> None:
        handler.write_text("#!/bin/sh\nprintf 'task-ok uid=%s\\n' \"$(id -u)\"\n")
        handler.chmod(0o755)
        root = self.root / "registry"
        root.mkdir(mode=0o700)
        storage = PrivateStorage(root)
        registry = EnrollmentRegistry(FileRegistry(storage), OpenSshKeyIssuer(storage))
        for site in ("test-a", "test-b"):
            registry.register_system(site, "test")
            registry.register_task(site, Task("fixture.status", self.account, sys.executable, str(handler)))
        unrelated, unrelated_key, _ = self._issue(registry, "test-b", "req-b", 60)
        grant, key, expires = self._issue(registry, "test-a", "req-a", 15)
        self.authorization.write_text(grant["authorized_keys"] + "\n")
        good = self._task(key, "fixture.status")
        assert good.returncode == 0, good.stderr
        assert good.stdout == f"task-ok uid={pwd.getpwnam(self.account).pw_uid}\n"
        print("PASS: approved task runs as its named non-root account", flush=True)

        for command in ("", "id", "fixture.status argument"):
            denied = self._task(key, command)
            assert denied.returncode == 1 and not denied.stdout, denied.stderr
        forwarded = self._connection(key, "-W", f"127.0.0.1:{self.port}")
        assert forwarded.returncode != 0 and "administratively prohibited" in forwarded.stderr, forwarded.stderr
        assert self._task(unrelated_key, "fixture.status").returncode == 255
        print("PASS: shell, other commands, forwarding and the other system's key denied", flush=True)

        assert registry.revoke(grant["grant_id"])["target_removal_verified"] is False
        assert self._task(key, "fixture.status").returncode == 0
        print("PASS: central revocation does not claim a target-side change", flush=True)
        time.sleep(max(0, (expires - datetime.now(timezone.utc)).total_seconds()) + 1)
        assert self._task(key, "fixture.status").returncode == 255
        print("PASS: target refuses new authentication after grant expiry", flush=True)

        self.authorization.write_text(unrelated["authorized_keys"] + "\n")
        assert self._task(unrelated_key, "fixture.status").returncode == 0
        self.authorization.write_text("")
        assert self._task(unrelated_key, "fixture.status").returncode == 255
        print("PASS: removing the authorization stops a still-unexpired key", flush=True)

    def run(self) -> None:
        """Start, test and terminate a separate SSH daemon."""
        config = self._configure()
        subprocess.run(["/usr/sbin/sshd", "-t", "-f", str(config)], check=True)
        with (self.root / "sshd.log").open("w+") as log:
            daemon = subprocess.Popen(
                ["/usr/sbin/sshd", "-D", "-e", "-f", str(config)],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            )
            try:
                for _ in range(50):
                    if daemon.poll() is not None:
                        raise RuntimeError("Disposable sshd exited.")
                    try:
                        with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("Disposable sshd did not start.")
                self._verify()
            except (AssertionError, RuntimeError):
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise
            finally:
                daemon.terminate()
                daemon.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--account", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or pwd.getpwnam(args.account).pw_uid == 0:
        parser.error("Run as root with an existing non-root test account.")
    with tempfile.TemporaryDirectory(prefix="dwlabenroll-test-", dir="/run") as directory:
        SshAcceptance(Path(directory), args.account).run()


if __name__ == "__main__":
    main()
