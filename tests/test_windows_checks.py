"""Windows checks and probes with mocked output. No real host is inspected."""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cyberaudit.checks import REGISTRY
from cyberaudit.core import windows
from cyberaudit.core.executor import Result
from cyberaudit.models import Status


def fw(domain: str, private: str, public: str) -> str:
    names = ("Domain", "Private", "Public")
    return json.dumps(
        [{"Name": n, "Enabled": v} for n, v in zip(names, (domain, private, public))]
    )


def ok(output: str) -> Any:
    return lambda probe: Result("OK", output, 0)


CASES = [
    (
        "win-defender",
        '{"AntivirusEnabled":true,"RealTimeProtectionEnabled":true}',
        Status.PASS,
    ),
    (
        "win-defender",
        '{"AntivirusEnabled":true,"RealTimeProtectionEnabled":false}',
        Status.FAIL,
    ),
    (
        "win-defender",
        '{"AntivirusEnabled":false,"RealTimeProtectionEnabled":false}',
        Status.MANUAL_REVIEW,
    ),
    (
        "win-defender",
        '{"AntivirusEnabled":"yes","RealTimeProtectionEnabled":true}',
        Status.ERROR,
    ),
    ("win-firewall", fw("True", "True", "True"), Status.PASS),
    ("win-firewall", fw("True", "False", "True"), Status.FAIL),
    ("win-firewall", fw("True", "True", "NotConfigured"), Status.ERROR),
    ("win-firewall", '[{"Name":"Domain","Enabled":"True"}]', Status.ERROR),
    ("win-smb1", '{"EnableSMB1Protocol":false}', Status.PASS),
    ("win-smb1", '{"EnableSMB1Protocol":true}', Status.FAIL),
    ("win-smb1", '{"EnableSMB1Protocol":null}', Status.ERROR),
    ("win-uac", '{"EnableLUA":1,"ConsentPromptBehaviorAdmin":5}', Status.PASS),
    ("win-uac", '{"EnableLUA":1,"ConsentPromptBehaviorAdmin":2}', Status.PASS),
    ("win-uac", '{"EnableLUA":1,"ConsentPromptBehaviorAdmin":0}', Status.FAIL),
    ("win-uac", '{"EnableLUA":0,"ConsentPromptBehaviorAdmin":5}', Status.FAIL),
    (
        "win-uac",
        '{"EnableLUA":null,"ConsentPromptBehaviorAdmin":null}',
        Status.NOT_ASSESSED,
    ),
    ("win-uac", '{"EnableLUA":1,"ConsentPromptBehaviorAdmin":9}', Status.ERROR),
    ("win-uac", '{"EnableLUA":true,"ConsentPromptBehaviorAdmin":5}', Status.ERROR),
]


def test_registry_contains_ten_windows_checks() -> None:
    assert set(REGISTRY) == {
        "win-defender",
        "win-firewall",
        "win-smb1",
        "win-uac",
        "win-password-policy",
        "win-lockout-policy",
        "win-local-admins",
        "win-bitlocker",
        "win-updates",
        "win-rdp",
    }
    assert REGISTRY["win-smb1"].needs_admin is True


@pytest.mark.parametrize(("check_id", "output", "expected"), CASES)
def test_evaluation(check_id: str, output: str, expected: Status) -> None:
    result = REGISTRY[check_id].run(ok(output), "Windows")
    assert result.status is expected
    assert result.observed


@pytest.mark.parametrize("check_id", sorted(REGISTRY))
@pytest.mark.parametrize(
    ("probe_status", "expected"),
    [
        ("MISSING", Status.NOT_ASSESSED),
        ("INSUFFICIENT_PERMISSIONS", Status.INSUFFICIENT_PERMISSIONS),
        ("TIMEOUT", Status.ERROR),
        ("ERROR", Status.ERROR),
    ],
)
def test_collection_failures_are_never_fail(
    check_id: str, probe_status: Any, expected: Status
) -> None:
    result = REGISTRY[check_id].run(lambda p: Result(probe_status), "Windows")
    assert result.status is expected


@pytest.mark.parametrize("check_id", sorted(REGISTRY))
@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ('{"error":"PermissionDenied"}', Status.INSUFFICIENT_PERMISSIONS),
        ('{"error":"ObjectNotFound"}', Status.NOT_ASSESSED),
        ('{"error":"InvalidOperation"}', Status.ERROR),
        ("not json", Status.ERROR),
        ("[]", Status.ERROR),
        ("[1, 2]", Status.ERROR),
    ],
)
def test_cmdlet_errors_and_bad_output(
    check_id: str, output: str, expected: Status
) -> None:
    assert REGISTRY[check_id].run(ok(output), "Windows").status is expected


def test_not_applicable_off_windows_and_runner_not_called() -> None:
    def boom(probe: windows.Probe) -> Result:
        raise AssertionError("probe must not run")

    result = REGISTRY["win-uac"].run(boom, "Linux")
    assert result.status is Status.NOT_APPLICABLE


def test_default_system_comes_from_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "cyberaudit.checks.base.detect", lambda: type("E", (), {"system": "Linux"})()
    )
    assert REGISTRY["win-uac"].run(ok("{}")).status is Status.NOT_APPLICABLE


# --- probe runner ---


def test_probe_missing_off_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(windows.platform, "system", lambda: "Linux")
    assert windows.run_probe(windows.Probe.UAC).status == "MISSING"


def test_probe_rejects_bad_timeout() -> None:
    with pytest.raises(ValueError):
        windows.run_probe(windows.Probe.UAC, timeout=0)
    with pytest.raises(ValueError):
        windows.run_probe(windows.Probe.UAC, timeout=31)


@pytest.fixture
def fake_ps(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    exe = tmp_path / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    exe.parent.mkdir(parents=True)
    exe.touch()
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    return exe


def test_probe_missing_when_powershell_absent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    assert windows.run_probe(windows.Probe.UAC).status == "MISSING"


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (FileNotFoundError(), "MISSING"),
        (PermissionError(), "INSUFFICIENT_PERMISSIONS"),
        (subprocess.TimeoutExpired("x", 1), "TIMEOUT"),
        (OSError(), "ERROR"),
    ],
)
def test_probe_exceptions(
    fake_ps: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception, expected: str
) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise exc

    monkeypatch.setattr(windows.subprocess, "run", boom)
    assert windows.run_probe(windows.Probe.UAC).status == expected


def test_probe_uses_fixed_argv_without_shell(
    fake_ps: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.update(cmd=cmd, kwargs=kwargs)
        return subprocess.CompletedProcess(cmd, 0, stdout=' {"a":1}\n')

    monkeypatch.setattr(windows.subprocess, "run", fake_run)
    result = windows.run_probe(windows.Probe.FIREWALL)
    assert result == Result("OK", '{"a":1}', 0)
    assert seen["cmd"][0] == str(fake_ps)
    assert "-NonInteractive" in seen["cmd"]
    assert seen["kwargs"]["shell"] is False
    assert "Get-NetFirewallProfile" in seen["cmd"][-1]


def test_probe_nonzero_exit_is_error(
    fake_ps: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        windows.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 3, stdout=""),
    )
    assert windows.run_probe(windows.Probe.UAC) == Result("ERROR", returncode=3)


def test_every_probe_has_a_read_only_query() -> None:
    forbidden = (
        "Set-",
        "Remove-",
        "New-",
        "Invoke-",
        "Start-",
        "Stop-",
        "Enable-",
        "Disable-",
        "SetValue",
        "DeleteValue",
        "DeleteSubKey",
        "CreateSubKey",
        ",$true",
        "/forcelogoff",
        "/minpwlen",
        "/maxpwage",
        "/lockoutthreshold",
    )
    assert set(windows._QUERIES) == set(windows.Probe)
    for probe in windows.Probe:
        script = windows._script(probe)
        assert not any(word in script for word in forbidden)
        assert '"' not in script  # no double quotes: argv quoting stays trivial
        assert script.count("'") % 2 == 0


def test_net_accounts_is_display_only() -> None:
    script = windows._script(windows.Probe.NET_ACCOUNTS)
    assert "net.exe') accounts 2>$null" in script
    assert "/" not in script.split("accounts", 1)[1].split("|", 1)[0]


@pytest.mark.parametrize(
    ("output", "text"),
    [
        (
            '{"Key0Exists":false,"EnableLUA":null,"ConsentPromptBehaviorAdmin":null}',
            "key absent",
        ),
        (
            '{"Key0Exists":true,"EnableLUA":null,"ConsentPromptBehaviorAdmin":null}',
            "Values not set",
        ),
        (
            '{"Key0Exists":true,"EnableLUA":1,"ConsentPromptBehaviorAdmin":null}',
            "Only one value",
        ),
    ],
)
def test_uac_unset_values_never_assume_a_default(output: str, text: str) -> None:
    result = REGISTRY["win-uac"].run(ok(output), "Windows")
    assert result.status is Status.NOT_ASSESSED
    assert text in result.observed
    assert "not assumed" in result.observed
