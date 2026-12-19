import json
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.core.executor import Result


@pytest.mark.parametrize("host", ["Windows", "Linux"])
@pytest.mark.parametrize(
    "result,status",
    [
        (Result("OK", "Python 3.11.1"), "PASS"),
        (Result("OK", "Python 3.10.9"), "FAIL"),
        (Result("OK", "unexpected private data"), "ERROR"),
        (Result("ERROR"), "ERROR"),
        (Result("TIMEOUT"), "ERROR"),
        (Result("MISSING"), "NOT_ASSESSED"),
        (Result("INSUFFICIENT_PERMISSIONS"), "INSUFFICIENT_PERMISSIONS"),
    ],
)
def test_runtime(host, result, status):
    runner = CliRunner()
    with (
        runner.isolated_filesystem(),
        patch("platform.system", return_value=host),
        patch("cyberaudit.cli.execute", return_value=result),
    ):
        args = ["scan", "--local", "--output", "audit.json"]
        run = runner.invoke(app, args)
        assert run.exit_code == int(status != "PASS")
        from pathlib import Path

        path = Path("audit.json")
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
        assert data["security_assessment"] == "NOT_ASSESSED"
        assert data["session"]["environment"]["system"] == host
        assert data["results"][1]["status"] == status
        assert "private data" not in raw + run.output
        assert runner.invoke(app, args).exit_code == 1
        assert path.read_text(encoding="utf-8") == raw


def test_scope():
    runner = CliRunner()
    assert "python-version" in runner.invoke(app, ["checks", "list"]).output
    assert runner.invoke(app, ["scan"]).exit_code == 2
    assert (
        runner.invoke(app, ["scan", "--local", "--output", "../file.json"]).exit_code
        == 2
    )
