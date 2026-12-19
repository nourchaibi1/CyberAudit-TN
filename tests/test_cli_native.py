"""CLI integration for native checks. Probes and the OS are mocked."""

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cyberaudit import cli
from cyberaudit.core.executor import Result
from cyberaudit.core.platform import Environment
from cyberaudit.core.windows import Probe
from cyberaudit.models import Status

runner = CliRunner()

PROBE_OUTPUT = {
    Probe.DEFENDER: '{"AntivirusEnabled":true,"RealTimeProtectionEnabled":true}',
    Probe.FIREWALL: json.dumps(
        [{"Name": n, "Enabled": "True"} for n in ("Domain", "Private", "Public")]
    ),
    Probe.SMB1: '{"error":"PermissionDenied"}',
    Probe.UAC: '{"Key0Exists":true,"EnableLUA":1,"ConsentPromptBehaviorAdmin":5}',
    Probe.NET_ACCOUNTS: json.dumps(
        {"Values": ["Never", "1", "42", "14", "24", "5", "30", "30", "WORKSTATION"]}
    ),
    Probe.ADMINS: '[{"Class":"User","Source":"Local"}]',
    Probe.BITLOCKER: json.dumps(
        [{"VolumeType": "OperatingSystem", "Protection": "On", "Status": "Encrypted"}]
    ),
    Probe.UPDATES: json.dumps(
        {
            "Key0Exists": False,
            "NoAutoUpdate": None,
            "AUOptions": None,
            "UseWUServer": None,
            "ServiceStartType": "Manual",
        }
    ),
    Probe.RDP: json.dumps(
        {
            "Key0Exists": True,
            "fDenyTSConnections": 1,
            "Key1Exists": True,
            "UserAuthentication": 1,
        }
    ),
}


def env(system: str) -> Callable[[], Environment]:
    return lambda: Environment(
        system=system,  # type: ignore[arg-type]
        release="11",
        architecture="AMD64",
        python="3.13.0",
    )


@pytest.fixture
def windows_host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "detect", env("Windows"))
    monkeypatch.setattr(
        cli, "run_probe", lambda probe: Result("OK", PROBE_OUTPUT[probe], 0)
    )


def test_default_scan_is_unchanged_and_runs_no_native_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(probe: Probe) -> Result:
        raise AssertionError("native probes must be opt-in")

    monkeypatch.setattr(cli, "run_probe", boom)
    result = runner.invoke(cli.app, ["scan", "--local"])
    assert result.exit_code == 0
    assert (
        "2/2 runtime requirements passed. Security controls NOT_ASSESSED."
        in result.output
    )
    assert "Native configuration checks" not in result.output


def test_checks_list_default_is_unchanged() -> None:
    result = runner.invoke(cli.app, ["checks", "list"])
    assert result.exit_code == 0
    assert "Runtime diagnostics only" in result.output
    assert "win-uac" not in result.output


def test_checks_list_native_shows_all_ten_without_running_probes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "run_probe", lambda probe: pytest.fail("no probes"))
    result = runner.invoke(cli.app, ["checks", "list", "--native"])
    assert result.exit_code == 0
    for check_id in cli.REGISTRY:
        assert check_id in result.output
    assert len(cli.REGISTRY) == 10


def test_native_scan_json(windows_host: None, tmp_path: Path) -> None:
    result = runner.invoke(
        cli.app, ["scan", "--local", "--native", "--output", "a.json"]
    )
    assert result.exit_code == 0, result.output
    assert "Technical evidence only" in result.output
    data = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))
    assert data["scope"] == "runtime_and_native"
    assert data["session"]["simulated"] is False
    statuses = {item["check_id"]: item["status"] for item in data["native"]}
    assert len(statuses) == 10
    assert statuses["win-defender"] == "PASS"
    assert statuses["win-smb1"] == Status.INSUFFICIENT_PERMISSIONS
    assert statuses["win-local-admins"] == "MANUAL_REVIEW"
    assert statuses["win-updates"] == "MANUAL_REVIEW"
    assert data["summary"]["INSUFFICIENT_PERMISSIONS"] == 1
    assert sum(data["summary"].values()) == 10
    assert "User" not in json.dumps(data["native"][5]["observed"]).replace("User/", "")


def test_native_scan_never_overwrites(windows_host: None, tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text("keep", encoding="utf-8")
    result = runner.invoke(
        cli.app, ["scan", "--local", "--native", "--output", "a.json"]
    )
    assert result.exit_code == 1
    assert (tmp_path / "a.json").read_text(encoding="utf-8") == "keep"


def test_native_scan_on_linux_is_not_applicable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "detect", env("Linux"))
    monkeypatch.setattr(
        cli, "run_probe", lambda probe: pytest.fail("no probes on Linux")
    )
    result = runner.invoke(
        cli.app, ["scan", "--local", "--native", "--output", "b.json"]
    )
    assert result.exit_code == 0, result.output
    data = json.loads((tmp_path / "b.json").read_text(encoding="utf-8"))
    assert {item["status"] for item in data["native"]} == {"NOT_APPLICABLE"}


def test_native_requires_local() -> None:
    assert runner.invoke(cli.app, ["scan", "--native"]).exit_code != 0


def test_native_scan_rejects_unsafe_output_path() -> None:
    result = runner.invoke(
        cli.app, ["scan", "--local", "--native", "--output", "../x.json"]
    )
    assert result.exit_code != 0
