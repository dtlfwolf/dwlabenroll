"""Verify that CLI password prompts explain rejections without leaking input."""

import getpass
from io import StringIO

import pytest

from dwlabenroll.cli import RegistryCli
from dwlabenroll.management import GatewayChannel


COMMAND = ["run-with-password", "--customer", "alpha", "--task", "account.create"]


@pytest.mark.parametrize(("password", "reason"), [
    ("short-test", "too short; use at least 16 characters"),
    ("x" * 129, "too long; use at most 128 characters"),
    ("test-only with spaces", "printable ASCII characters without spaces"),
    ("test-only-with-\u00e4", "printable ASCII characters without spaces"),
])
def test_invalid_interactive_input_never_reaches_gateway(monkeypatch, caplog, password, reason):
    prompts = []

    def hidden_input(prompt):
        prompts.append(prompt)
        return password

    def unexpected_request(*args):
        pytest.fail("Invalid input was sent to the gateway")

    monkeypatch.setattr(getpass, "getpass", hidden_input)
    monkeypatch.setattr(GatewayChannel, "request", unexpected_request)

    assert RegistryCli().run(COMMAND) == 1
    assert len(prompts) == 1
    assert "16-128 printable ASCII characters, no spaces" in prompts[0]
    assert reason in caplog.text
    assert password not in caplog.text


@pytest.mark.parametrize("length", [16, 128])
def test_stdin_accepts_password_limits(monkeypatch, capsys, length):
    password = "x" * (length - 1) + "!"

    def request(self, command, fields):
        assert command == "run-with-password"
        assert fields == {"customer": "alpha", "task": "account.create", "password": password}
        return {"result": {"task": "account.create"}}

    monkeypatch.setattr("sys.stdin", StringIO(password + "\n"))
    monkeypatch.setattr(GatewayChannel, "request", request)

    assert RegistryCli().run([*COMMAND, "--password-stdin"]) == 0
    assert password not in capsys.readouterr().out


def test_stdin_reports_oversized_password(monkeypatch, caplog):
    password = "x" * 300

    def unexpected_request(*args):
        pytest.fail("Oversized input was sent to the gateway")

    monkeypatch.setattr("sys.stdin", StringIO(password + "\n"))
    monkeypatch.setattr(GatewayChannel, "request", unexpected_request)

    assert RegistryCli().run([*COMMAND, "--password-stdin"]) == 1
    assert "too long; use at most 128 characters" in caplog.text
    assert "x" * 130 not in caplog.text
