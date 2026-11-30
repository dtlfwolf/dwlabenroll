"""Restricted OpenSSH forced command with an explicit optional input protocol."""

from __future__ import annotations

import logging
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import syslog

from .domain import EnrollmentError, Policy, Task
from .task_input import OperatorPassword


class TaskDispatcher:
    """Enforce the key's operation and execute the fixed local handler."""

    @staticmethod
    def _trusted_handler(handler: Path) -> None:
        for item in reversed(handler.parents):
            info = item.lstat()
            if (
                not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)
            ):
                raise EnrollmentError("Untrusted handler directory.")
        info = handler.lstat()
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or not info.st_mode & stat.S_IXOTH
            or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
        ):
            raise EnrollmentError("Handler must be a root-owned, unprivileged executable.")

    def run(self, task: str, account: str, handler: str, requested: str,
            protocol: str = "none") -> int:
        """Accept only the exact task and the input schema registered for its key."""
        task, account = Policy.operation(task), Policy.account(account)
        path = Path(Policy.executable(handler))
        uid = os.geteuid()
        if uid == 0 or pwd.getpwuid(uid).pw_name != account or requested != task:
            raise EnrollmentError("The SSH grant does not authorize this request.")
        self._trusted_handler(path)
        if protocol not in {"none", Task.SECRET_INPUT}:
            raise EnrollmentError("Unsupported task input protocol.")
        source = ({"input": OperatorPassword.read(0).frame()} if protocol == Task.SECRET_INPUT
                  else {"stdin": subprocess.DEVNULL})
        return subprocess.run(
            [str(path)], **source,
            cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            check=False, timeout=90 if protocol == Task.SECRET_INPUT else 60,
        ).returncode


def main() -> int:
    """Dispatch arguments provided by the installed authorized_keys entry."""
    if len(sys.argv) not in {5, 6}:
        return 1
    grant = task = "-"
    result = 1
    try:
        grant = Policy.identifier(sys.argv[1])
        task = Policy.operation(sys.argv[2])
        result = TaskDispatcher().run(
            *sys.argv[2:5], os.environ.get("SSH_ORIGINAL_COMMAND", ""),
            *sys.argv[5:],
        )
    except (EnrollmentError, KeyError, OSError, subprocess.SubprocessError):
        logging.error("dwlabenroll: denied or failed restricted task.")
    finally:
        syslog.syslog(
            syslog.LOG_NOTICE,
            f"dwlabenroll dispatch uid={os.geteuid()} grant={grant} task={task} result={result}",
        )
    return result


if __name__ == "__main__":
    raise SystemExit(main())
