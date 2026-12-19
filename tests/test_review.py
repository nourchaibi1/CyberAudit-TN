import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.models import Status

runner = CliRunner()


def read():
    return runner.invoke(
        app, ["review", "import", "--input", "form.json"], env={"COLUMNS": "160"}
    )


@pytest.mark.parametrize("system", ["windows", "linux"])
def test_review(system):
    with runner.isolated_filesystem():
        args = ["review", "template", "--system", system, "--output", "form.json"]
        assert runner.invoke(app, args).exit_code == 0
        path = Path("form.json")
        original = path.read_bytes()
        assert runner.invoke(app, args).exit_code == 1
        assert path.read_bytes() == original
        data = json.loads(original)
        assert data["simulated"] is True
        assert len(data["answers"]) == 10
        assert "NOT_ASSESSED: 10" in read().output
        data["source"] = "authorized_import"
        data["answers"] = dict(zip(data["answers"], Status))
        path.write_text(json.dumps(data), encoding="utf-8")
        result = read()
        assert result.exit_code == 0
        assert "authorized_import" in result.output
        assert "SIMULATED" in result.output
        for status in Status:
            assert (
                f"{status.value}: {3 if status == Status.NOT_ASSESSED else 1}"
                in result.output
            )


@pytest.mark.parametrize(
    "answers",
    [
        '{"defender":"private"}',
        '{"invalid":"PASS"}',
        '{"firewall":"PASS","firewall":"FAIL"}',
        "[]",
        '"' + ("a" * 65536) + '"',
    ],
    ids=["status", "topic", "duplicate", "type", "size"],
)
def test_invalid(answers):
    with runner.isolated_filesystem():
        Path("form.json").write_text(
            '{"system":"linux","source":"manual","simulated":true,"answers":'
            + answers
            + "}",
            encoding="utf-8",
        )
        result = read()
        assert result.exit_code == 1
        assert "private" not in result.output
        assert "Invalid review" in result.output


def test_bad_request():
    assert (
        runner.invoke(
            app, ["review", "template", "--system", "other", "--output", "form.json"]
        ).exit_code
        == 2
    )
    with runner.isolated_filesystem():
        assert read().exit_code == 1
