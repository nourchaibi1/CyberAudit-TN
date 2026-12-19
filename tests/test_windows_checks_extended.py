"""Password, lockout, administrators, BitLocker, update and RDP checks (mocked)."""

import json
from typing import Any

import pytest

from cyberaudit.checks import REGISTRY
from cyberaudit.core.executor import Result
from cyberaudit.models import Status


def ok(output: str) -> Any:
    return lambda probe: Result("OK", output, 0)


def acct(
    length: str = "14",
    history: str = "24",
    max_age: str = "90",
    threshold: str = "5",
    duration: str = "30",
    window: str = "30",
) -> str:
    values = ["Never", "1", max_age, length, history, threshold, duration, window]
    return json.dumps({"Values": [*values, "WORKSTATION"]})


def volumes(*rows: tuple[str, str, str]) -> str:
    keys = ("VolumeType", "Protection", "Status")
    return json.dumps([dict(zip(keys, row)) for row in rows])


def wu(
    no_auto: Any = None, options: Any = None, wsus: Any = None, svc: Any = "Manual"
) -> str:
    return json.dumps(
        {
            "Key0Exists": no_auto is not None or options is not None,
            "NoAutoUpdate": no_auto,
            "AUOptions": options,
            "UseWUServer": wsus,
            "ServiceStartType": svc,
        }
    )


def rdp(deny: Any, nla: Any) -> str:
    return json.dumps(
        {
            "Key0Exists": True,
            "fDenyTSConnections": deny,
            "Key1Exists": True,
            "UserAuthentication": nla,
        }
    )


FRENCH = json.dumps(
    {"Values": ["Jamais", "0", "42", "8", "Aucun", "Jamais", "30", "30", "WORKSTATION"]}
)
OS_ON = ("OperatingSystem", "On", "FullyEncrypted")

CASES = [
    ("win-password-policy", acct(length="14"), Status.PASS),
    ("win-password-policy", acct(length="12"), Status.PASS),
    ("win-password-policy", acct(length="10"), Status.PARTIAL),
    ("win-password-policy", acct(length="0"), Status.FAIL),
    ("win-password-policy", FRENCH, Status.PARTIAL),
    ("win-password-policy", json.dumps({"Values": ["a"] * 3}), Status.ERROR),
    ("win-password-policy", json.dumps({"Values": ["x"] * 9}), Status.ERROR),
    ("win-password-policy", json.dumps({"Values": [1] * 9}), Status.ERROR),
    ("win-password-policy", "{}", Status.ERROR),
    ("win-lockout-policy", acct(threshold="5", duration="30"), Status.PASS),
    ("win-lockout-policy", acct(threshold="10", duration="15"), Status.PASS),
    ("win-lockout-policy", acct(threshold="5", duration="10"), Status.PARTIAL),
    ("win-lockout-policy", acct(threshold="50", duration="30"), Status.PARTIAL),
    ("win-lockout-policy", acct(threshold="Never"), Status.FAIL),
    ("win-lockout-policy", acct(threshold="0"), Status.FAIL),
    ("win-lockout-policy", FRENCH, Status.FAIL),
    ("win-lockout-policy", json.dumps({"Values": ["1"]}), Status.ERROR),
    (
        "win-local-admins",
        json.dumps([{"Class": "User", "Source": "Local"}]),
        Status.MANUAL_REVIEW,
    ),
    (
        "win-local-admins",
        json.dumps({"Class": "Group", "Source": "Local"}),
        Status.MANUAL_REVIEW,
    ),
    ("win-local-admins", json.dumps([{"Class": "User"}]), Status.ERROR),
    ("win-bitlocker", volumes(OS_ON), Status.PASS),
    ("win-bitlocker", volumes(OS_ON, ("Data", "Off", "FullyDecrypted")), Status.PASS),
    (
        "win-bitlocker",
        volumes(("OperatingSystem", "Off", "FullyDecrypted")),
        Status.FAIL,
    ),
    (
        "win-bitlocker",
        volumes(("OperatingSystem", "Off", "FullyEncrypted")),
        Status.PARTIAL,
    ),
    (
        "win-bitlocker",
        volumes(("OperatingSystem", "Unknown", "Unknown")),
        Status.NOT_ASSESSED,
    ),
    ("win-bitlocker", volumes(("Data", "On", "FullyEncrypted")), Status.NOT_ASSESSED),
    ("win-bitlocker", json.dumps([{"VolumeType": "OperatingSystem"}]), Status.ERROR),
    ("win-updates", wu(no_auto=1), Status.FAIL),
    ("win-updates", wu(no_auto=0, options=1), Status.FAIL),
    ("win-updates", wu(no_auto=0, options=4, svc="Disabled"), Status.FAIL),
    ("win-updates", wu(no_auto=0, options=4), Status.PASS),
    ("win-updates", wu(options=3, wsus=1), Status.PASS),
    ("win-updates", wu(no_auto=0, options=2), Status.PARTIAL),
    ("win-updates", wu(), Status.MANUAL_REVIEW),
    ("win-updates", wu(no_auto=0), Status.MANUAL_REVIEW),
    ("win-updates", wu(no_auto=0, options=9), Status.MANUAL_REVIEW),
    ("win-updates", wu(no_auto="x"), Status.ERROR),
    ("win-updates", wu(no_auto=0, options=4, svc=None), Status.ERROR),
    ("win-rdp", rdp(1, None), Status.PASS),
    ("win-rdp", rdp(0, 1), Status.MANUAL_REVIEW),
    ("win-rdp", rdp(0, None), Status.MANUAL_REVIEW),
    ("win-rdp", rdp(0, 0), Status.FAIL),
    ("win-rdp", rdp(None, 1), Status.NOT_ASSESSED),
    ("win-rdp", rdp("0", 1), Status.ERROR),
]


@pytest.mark.parametrize(("check_id", "output", "expected"), CASES)
def test_evaluation(check_id: str, output: str, expected: Status) -> None:
    result = REGISTRY[check_id].run(ok(output), "Windows")
    assert result.status is expected
    assert result.observed


def test_unknown_updates_service_state_is_reported_not_guessed() -> None:
    result = REGISTRY["win-updates"].run(
        ok(wu(no_auto=0, options=4, svc="")), "Windows"
    )
    assert result.status is Status.PASS
    assert "StartType=unknown" in result.observed


def test_admin_check_never_returns_account_names() -> None:
    rows = [
        {"Class": "User", "Source": "Local"},
        {"Class": "User", "Source": "MicrosoftAccount"},
        {"Class": "Group", "Source": "ActiveDirectory"},
    ]
    result = REGISTRY["win-local-admins"].run(ok(json.dumps(rows)), "Windows")
    assert result.status is Status.MANUAL_REVIEW
    assert result.observed.startswith("3 members")
    assert "User/Local: 1" in result.observed
    assert "names not collected" in result.observed


def test_admin_check_is_never_automatically_compliant() -> None:
    rows = json.dumps([{"Class": "User", "Source": "Local"}])
    assert REGISTRY["win-local-admins"].run(ok(rows), "Windows").status not in (
        Status.PASS,
        Status.FAIL,
    )


@pytest.mark.parametrize("check_id", ["win-bitlocker", "win-smb1"])
def test_admin_needed_checks_report_permission_denied(check_id: str) -> None:
    out = ok('{"error":"PermissionDenied"}')
    assert (
        REGISTRY[check_id].run(out, "Windows").status is Status.INSUFFICIENT_PERMISSIONS
    )
    assert REGISTRY[check_id].needs_admin is True


def test_bitlocker_missing_cmdlet_is_not_assessed() -> None:
    result = REGISTRY["win-bitlocker"].run(ok('{"error":"ObjectNotFound"}'), "Windows")
    assert result.status is Status.NOT_ASSESSED


def test_two_policy_checks_share_one_probe() -> None:
    assert REGISTRY["win-password-policy"].probe is REGISTRY["win-lockout-policy"].probe
