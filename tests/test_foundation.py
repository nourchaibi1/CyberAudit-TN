import subprocess
import sys
from importlib.metadata import version
from unittest.mock import patch
from uuid import uuid4

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.core.executor import Diagnostic, Result, execute
from cyberaudit.core.platform import detect
from cyberaudit.models import Audit, Control, Evidence, Finding, Status

task = Diagnostic.PYTHON_VERSION


@pytest.mark.parametrize(
    "name,expected",
    [("Windows", "Windows"), ("Linux", "Linux"), ("Darwin", "Unsupported")],
)
def test_platform(name, expected):
    with patch("cyberaudit.core.platform.platform") as host:
        host.system.return_value = name
        host.release.return_value = "1"
        host.machine.return_value = "x86_64"
        host.python_version.return_value = "3.11"
        assert detect().system == expected


@pytest.mark.parametrize(
    "error,status",
    [
        (PermissionError(), "INSUFFICIENT_PERMISSIONS"),
        (FileNotFoundError(), "MISSING"),
        (subprocess.TimeoutExpired("python", 1), "TIMEOUT"),
        (OSError(), "ERROR"),
    ],
)
def test_failures(error, status):
    with patch("subprocess.run", side_effect=error):
        assert execute(task) == Result(status)


@pytest.mark.parametrize("code", [0, 1])
def test_command(code):
    with patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], code, "Python 3.11\n"),
    ) as run:
        result = execute(task, timeout=2)
        assert run.call_args.args == ([sys.executable, "-I", "-S", "--version"],)
        opts = run.call_args.kwargs
        assert opts["shell"] is False and opts["timeout"] == 2
        assert opts["stdin"] == subprocess.DEVNULL
        assert result == (
            Result("OK", "Python 3.11", 0) if not code else Result("ERROR", "", 1)
        )


@pytest.mark.parametrize(
    "action,limit", [(task, 0), (task, 31), (task, float("nan")), ("unknown", 1)]
)
def test_invalid(action, limit):
    with patch("subprocess.run") as run, pytest.raises(ValueError):
        execute(action, timeout=limit)
    run.assert_not_called()


def test_missing_runtime(monkeypatch):
    monkeypatch.setattr(sys, "executable", "")
    assert execute(task).status == "MISSING"


@pytest.mark.parametrize(
    "arg,label", [("--help", "doctor"), ("--version", version("cyberaudit-tn"))]
)
def test_cli(arg, label):
    result = CliRunner().invoke(app, [arg])
    assert result.exit_code == 0 and label in result.output


@pytest.mark.parametrize(
    "system,status,code",
    [
        ("Linux", "OK", 0),
        ("Windows", "OK", 0),
        ("Windows", "TIMEOUT", 1),
        ("Darwin", "OK", 1),
    ],
)
def test_doctor(system, status, code):
    with (
        patch("platform.system", return_value=system),
        patch("cyberaudit.cli.execute", return_value=Result(status)),
    ):
        result = CliRunner().invoke(app, ["doctor"])
        assert result.exit_code == code and status in result.output


def test_contracts():
    audit = Audit(environment=detect(), simulated=True)
    assert Audit.model_validate_json(audit.model_dump_json()) == audit
    with pytest.raises(ValidationError):
        Audit.model_validate(
            {**audit.model_dump(), "started_at": "2026-01-01T12:00:00"}
        )
    with pytest.raises(ValidationError):
        Evidence(id=uuid4(), audit_id=audit.id, check_id="demo", sha256="bad")
    assert Finding(check_id="demo", status="ERROR").status is Status.ERROR
    with pytest.raises(ValidationError):
        Control(id=" ", framework="demo", description="demo", manual_review="demo")
