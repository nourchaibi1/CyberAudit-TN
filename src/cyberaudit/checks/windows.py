"""Windows configuration checks. Pure evaluation of read-only probe output.

Thresholds are this project's baseline, not an official ANCS requirement.
A check never reports FAIL because data was missing or a command failed.
"""

import re
from collections import Counter
from typing import Any

from cyberaudit.checks.base import Check, register
from cyberaudit.core.windows import Probe
from cyberaudit.models import Status

Rows = list[dict[str, Any]]


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _opt_int(*values: Any) -> bool:
    """True when every value is an integer or absent (null)."""
    return all(value is None or _int(value) for value in values)


def _num(value: str) -> int | None:
    """Parse a locale-independent number; words such as 'Never' give None."""
    return int(value) if re.fullmatch(r"[0-9]{1,6}", value) else None


def _show(value: int | None, absent: str) -> str:
    return absent if value is None else str(value)


@register
class Defender(Check):
    """Microsoft Defender Antivirus state."""

    id = "win-defender"
    title = "Microsoft Defender Antivirus"
    system = "Windows"
    probe = Probe.DEFENDER
    expected = "Antivirus and real-time protection enabled"

    def evaluate(self, rows: Rows) -> tuple[Status, str]:
        av = rows[0].get("AntivirusEnabled")
        rtp = rows[0].get("RealTimeProtectionEnabled")
        if not (isinstance(av, bool) and isinstance(rtp, bool)):
            return Status.ERROR, "Unexpected probe output"
        seen = f"AntivirusEnabled={av}, RealTimeProtectionEnabled={rtp}"
        if av and rtp:
            return Status.PASS, seen
        if not av:
            return Status.MANUAL_REVIEW, seen + " (third-party antivirus may apply)"
        return Status.FAIL, seen


@register
class Firewall(Check):
    """Windows Defender Firewall profiles."""

    id = "win-firewall"
    title = "Windows Firewall profiles"
    system = "Windows"
    probe = Probe.FIREWALL
    expected = "Domain, Private and Public profiles enabled"

    def evaluate(self, rows: Rows) -> tuple[Status, str]:
        profiles = {str(row.get("Name")): row.get("Enabled") for row in rows}
        valid = set(profiles) == {"Domain", "Private", "Public"} and all(
            value in ("True", "False") for value in profiles.values()
        )
        if not valid:
            return Status.ERROR, "Unexpected probe output"
        seen = ", ".join(f"{name}={profiles[name]}" for name in sorted(profiles))
        enabled = all(value == "True" for value in profiles.values())
        return (Status.PASS if enabled else Status.FAIL), seen


@register
class SMB1(Check):
    """SMBv1 server protocol."""

    id = "win-smb1"
    title = "SMBv1 server protocol"
    system = "Windows"
    probe = Probe.SMB1
    expected = "SMBv1 server protocol disabled"
    needs_admin = True

    def evaluate(self, rows: Rows) -> tuple[Status, str]:
        value = rows[0].get("EnableSMB1Protocol")
        if not isinstance(value, bool):
            return Status.ERROR, "Unexpected probe output"
        return (Status.FAIL if value else Status.PASS), f"EnableSMB1Protocol={value}"


@register
class UAC(Check):
    """User Account Control."""

    id = "win-uac"
    title = "User Account Control"
    system = "Windows"
    probe = Probe.UAC
    expected = "UAC enabled and admin elevation always prompts"

    def evaluate(self, rows: Rows) -> tuple[Status, str]:
        lua = rows[0].get("EnableLUA")
        prompt = rows[0].get("ConsentPromptBehaviorAdmin")
        if lua is None or prompt is None:
            # An absent registry value does not prove the effective setting, so
            # no default is assumed.
            if rows[0].get("Key0Exists") is False:
                where = "Policies\\System key absent"
            elif lua is None and prompt is None:
                where = "Values not set in the 64-bit registry view"
            else:
                where = "Only one value set"
            return Status.NOT_ASSESSED, f"{where}; OS default not assumed"
        if not (_int(lua) and _int(prompt)):
            return Status.ERROR, "Unexpected probe output"
        seen = f"EnableLUA={lua}, ConsentPromptBehaviorAdmin={prompt}"
        if lua == 0 or prompt == 0:
            return Status.FAIL, seen
        if lua == 1 and prompt in (1, 2, 3, 5):
            return Status.PASS, seen
        return Status.ERROR, seen


def _policy(rows: Rows) -> list[str] | None:
    """Return the positional `net accounts` values, or None if malformed."""
    values = rows[0].get("Values")
    if (
        not isinstance(values, list)
        or len(values) < 8
        or not all(isinstance(item, str) for item in values)
    ):
        return None
    return values


@register
class PasswordPolicy(Check):
    """Local password policy."""

    id = "win-password-policy"
    title = "Local password policy"
    system = "Windows"
    probe = Probe.NET_ACCOUNTS
    expected = "Minimum password length of at least 12 characters"

    def evaluate(self, rows: Rows) -> tuple[Status, str]:
        values = _policy(rows)
        length = _num(values[3]) if values else None
        if values is None or length is None:
            return Status.ERROR, "Unexpected probe output"
        history = _show(_num(values[4]), "none")
        max_age = _show(_num(values[2]), "unlimited")
        seen = f"MinLength={length}, History={history}, MaxAgeDays={max_age}"
        if length >= 12:
            return Status.PASS, seen
        if length >= 8:
            return Status.PARTIAL, seen
        return Status.FAIL, seen


@register
class LockoutPolicy(Check):
    """Local account lockout policy."""

    id = "win-lockout-policy"
    title = "Account lockout policy"
    system = "Windows"
    probe = Probe.NET_ACCOUNTS
    expected = "Lockout after 1-10 failed attempts, duration of at least 15 minutes"

    def evaluate(self, rows: Rows) -> tuple[Status, str]:
        values = _policy(rows)
        if values is None:
            return Status.ERROR, "Unexpected probe output"
        threshold, duration = _num(values[5]), _num(values[6])
        window = _num(values[7])
        if not threshold:
            # 'Never' (localized) or 0: lockout is not enforced.
            return Status.FAIL, "LockoutThreshold=not enforced"
        seen = (
            f"LockoutThreshold={threshold}, DurationMin={_show(duration, 'n/a')}, "
            f"ObservationWindowMin={_show(window, 'n/a')}"
        )
        if threshold <= 10 and duration is not None and duration >= 15:
            return Status.PASS, seen
        return Status.PARTIAL, seen


@register
class LocalAdmins(Check):
    """Membership of the local Administrators group (counts only)."""

    id = "win-local-admins"
    title = "Local administrator accounts"
    system = "Windows"
    probe = Probe.ADMINS
    expected = "Administrators membership approved by the auditor"

    def evaluate(self, rows: Rows) -> tuple[Status, str]:
        kinds: Counter[str] = Counter()
        for row in rows:
            account, source = row.get("Class"), row.get("Source")
            if not (isinstance(account, str) and isinstance(source, str)):
                return Status.ERROR, "Unexpected probe output"
            kinds[f"{account}/{source}"] += 1
        detail = ", ".join(f"{kind}: {kinds[kind]}" for kind in sorted(kinds))
        # Membership can only be judged against an approved list: never automatic.
        return (
            Status.MANUAL_REVIEW,
            f"{len(rows)} members ({detail}); names not collected",
        )


@register
class BitLocker(Check):
    """BitLocker protection of the operating system volume."""

    id = "win-bitlocker"
    title = "BitLocker status"
    system = "Windows"
    probe = Probe.BITLOCKER
    expected = "Operating system volume protected by BitLocker"
    needs_admin = True

    def evaluate(self, rows: Rows) -> tuple[Status, str]:
        volumes = []
        for row in rows:
            kind, protection, state = (
                row.get("VolumeType"),
                row.get("Protection"),
                row.get("Status"),
            )
            if not all(isinstance(item, str) for item in (kind, protection, state)):
                return Status.ERROR, "Unexpected probe output"
            volumes.append((kind, protection, state))
        system = [volume for volume in volumes if volume[0] == "OperatingSystem"]
        data = [volume for volume in volumes if volume[0] != "OperatingSystem"]
        if not system:
            return Status.NOT_ASSESSED, "No operating system volume reported"
        _, protection, state = system[0]
        unprotected = sum(volume[1] != "On" for volume in data)
        seen = (
            f"OS volume Protection={protection}, Status={state}; "
            f"other volumes: {len(data)} ({unprotected} not protected)"
        )
        if protection == "On":
            return Status.PASS, seen
        if protection == "Off":
            decrypted = state == "FullyDecrypted"
            return (Status.FAIL if decrypted else Status.PARTIAL), seen
        return Status.NOT_ASSESSED, seen


@register
class WindowsUpdate(Check):
    """Automatic update policy and service state."""

    id = "win-updates"
    title = "Windows Update configuration"
    system = "Windows"
    probe = Probe.UPDATES
    expected = "Automatic updates not disabled; update service not disabled"

    def evaluate(self, rows: Rows) -> tuple[Status, str]:
        row = rows[0]
        no_auto, options = row.get("NoAutoUpdate"), row.get("AUOptions")
        wsus, service = row.get("UseWUServer"), row.get("ServiceStartType")
        if not _opt_int(no_auto, options, wsus) or not isinstance(service, str):
            return Status.ERROR, "Unexpected probe output"
        seen = (
            f"NoAutoUpdate={no_auto}, AUOptions={options}, UseWUServer={wsus}, "
            f"wuauserv StartType={service or 'unknown'}"
        )
        if no_auto == 1 or options == 1 or service == "Disabled":
            return Status.FAIL, seen
        if no_auto is None and options is None:
            return Status.MANUAL_REVIEW, seen + " (no policy; defaults not assumed)"
        if options in (3, 4, 5):
            return Status.PASS, seen
        if options in (2, 7):
            return Status.PARTIAL, seen
        return Status.MANUAL_REVIEW, seen + " (unrecognized configuration)"


@register
class RemoteDesktop(Check):
    """Remote Desktop and Network Level Authentication."""

    id = "win-rdp"
    title = "Remote Desktop configuration"
    system = "Windows"
    probe = Probe.RDP
    expected = "Remote Desktop disabled, or enabled with NLA and approved scope"

    def evaluate(self, rows: Rows) -> tuple[Status, str]:
        deny = rows[0].get("fDenyTSConnections")
        nla = rows[0].get("UserAuthentication")
        if not _opt_int(deny, nla):
            return Status.ERROR, "Unexpected probe output"
        if deny is None:
            return Status.NOT_ASSESSED, "fDenyTSConnections not found"
        if deny != 0:
            return Status.PASS, f"fDenyTSConnections={deny} (Remote Desktop disabled)"
        seen = f"fDenyTSConnections=0 (enabled), UserAuthentication={nla}"
        if nla == 0:
            return Status.FAIL, seen + " (NLA not required)"
        suffix = "scope must be approved" if nla == 1 else "NLA setting not found"
        return Status.MANUAL_REVIEW, f"{seen}; {suffix}"
