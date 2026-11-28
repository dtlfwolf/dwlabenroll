"""Owner-only registry storage and OpenSSH key generation for Linux."""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from typing import Iterator

from .domain import EnrollmentError, Policy


class PrivateStorage:
    """Require an owner-only state directory and refuse links and unsafe modes."""

    def __init__(self, root: Path) -> None:
        self.root = Path(os.path.abspath(root))
        if self.root == Path("/"):
            raise EnrollmentError("A dedicated registry directory is required.")

    @staticmethod
    def _directory_flags() -> int:
        return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def validate(self) -> None:
        """Check every component before using any persistent registry files."""
        owner = os.geteuid()
        fd = os.open("/", self._directory_flags())
        try:
            for part in self.root.parts[1:]:
                child = os.open(part, self._directory_flags(), dir_fd=fd)
                os.close(fd)
                fd = child
                info = os.fstat(fd)
                sticky_root = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
                if info.st_uid not in {0, owner} or (
                    info.st_mode & 0o022 and not sticky_root
                ):
                    raise EnrollmentError("Untrusted registry directory ancestry.")
            if info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o700:
                raise EnrollmentError("The registry directory must be owned by the caller with mode 0700.")
        except OSError:
            raise EnrollmentError("Cannot open the provisioned registry directory without following links.") from None
        finally:
            os.close(fd)

    @contextmanager
    def open_private(self, path: Path, flags: int = os.O_RDONLY) -> Iterator[int]:
        """Open a private, singly linked and owner-controlled regular file."""
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
            ):
                raise EnrollmentError("Unsafe registry file owner, type or permissions.")
            yield fd
        finally:
            os.close(fd)

    def key_directory(self, *components: str) -> Path:
        """Create private key hierarchy components without adopting unsafe paths."""
        path = self.root
        for name in components:
            path /= name
            path.mkdir(mode=0o700, exist_ok=True)
            info = path.lstat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise EnrollmentError("Unsafe key directory.")
        return path

    @staticmethod
    def sync_directory(path: Path) -> None:
        """Persist directory entry changes on local storage."""
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class FileRegistry:
    """Serialize writes and publish metadata atomically; no secrets in JSON."""

    def __init__(self, storage: PrivateStorage) -> None:
        self.storage = storage
        self._path = storage.root / "registry.json"

    @contextmanager
    def locked(self) -> Iterator[dict]:
        """Hold the registry lock across read, mutation and publication."""
        self.storage.validate()
        lock = self.storage.root / ".lock"
        with self.storage.open_private(lock, os.O_RDWR | os.O_CREAT) as fd:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield self._read()

    def _read(self) -> dict:
        try:
            with self.storage.open_private(self._path) as fd:
                with os.fdopen(os.dup(fd), encoding="utf-8") as source:
                    state = json.load(source)
        except FileNotFoundError:
            return {"schema": 1, "systems": {}, "tasks": {}, "grants": {}, "audit": []}
        except (UnicodeError, ValueError):
            raise EnrollmentError("Invalid registry data.") from None
        if (
            not isinstance(state, dict)
            or state.get("schema") != 1
            or not all(isinstance(state.get(key), dict) for key in ("systems", "tasks", "grants"))
            or not isinstance(state.get("audit"), list)
        ):
            raise EnrollmentError("Unsupported or invalid registry schema.")
        return state

    def save(self, state: dict) -> None:
        """Publish a new metadata snapshot while the caller holds the lock."""
        fd, name = tempfile.mkstemp(prefix=".registry-", dir=self.storage.root)
        path = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as target:
                json.dump(state, target, sort_keys=True, indent=2)
                target.write("\n")
                target.flush()
                os.fsync(target.fileno())
            os.replace(path, self._path)
            self.storage.sync_directory(self.storage.root)
        finally:
            path.unlink(missing_ok=True)


class OpenSshKeyIssuer:
    """Generate an Ed25519 key pair without returning the private key."""

    def __init__(self, storage: PrivateStorage) -> None:
        self._storage = storage

    def issue(self, hierarchy: tuple[str, str, str, str]) -> str:
        """Persist a new key in its private directory and return the public half."""
        customer, system, task, grant = hierarchy
        parent = self._storage.key_directory(
            "keys", Policy.identifier(customer), Policy.identifier(system), Policy.operation(task)
        )
        directory = parent / Policy.identifier(grant)
        directory.mkdir(mode=0o700)
        path = directory / "identity"
        try:
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C"}, check=True, timeout=30,
            )
            with self._storage.open_private(path) as fd:
                os.fsync(fd)
            public_path = path.with_suffix(".pub")
            public_key = Policy.public_key(public_path.read_text(encoding="ascii").strip())
            public_path.unlink()
            for ancestor in (directory, *directory.parents):
                self._storage.sync_directory(ancestor)
                if ancestor == self._storage.root:
                    break
            return public_key
        except (OSError, UnicodeError, subprocess.SubprocessError, EnrollmentError):
            shutil.rmtree(directory)
            raise EnrollmentError("Could not create a private OpenSSH grant key.") from None
