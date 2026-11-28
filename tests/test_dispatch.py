"""Verify that only the named task is accepted before execution."""

import pytest

from dwlabenroll.dispatch import TaskDispatcher
from dwlabenroll.domain import EnrollmentError


@pytest.mark.parametrize("requested", ["", "backup.other", "backup.status; id", "backup.status --all"])
def test_other_commands_denied_before_taking_handler_path(monkeypatch, requested):
    monkeypatch.setattr("dwlabenroll.dispatch.os.geteuid", lambda: 123)
    monkeypatch.setattr("dwlabenroll.dispatch.pwd.getpwuid", lambda uid: type("User", (), {"pw_name": "managed"})())
    with pytest.raises(EnrollmentError, match="does not authorize"):
        TaskDispatcher().run("backup.status", "managed", "/nonexistent/handler", requested)


def test_root_dispatch_denied_even_with_nonroot_account(monkeypatch):
    monkeypatch.setattr("dwlabenroll.dispatch.os.geteuid", lambda: 0)
    with pytest.raises(EnrollmentError, match="does not authorize"):
        TaskDispatcher().run("backup.status", "managed", "/nonexistent/handler", "backup.status")
