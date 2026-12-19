"""Fixed, read-only Windows probes. No caller-supplied text reaches PowerShell.

Every probe is a hard-coded query. Registry keys are opened read-only in the
64-bit view; ``net accounts`` is only ever called with no arguments (display).
"""

import os
import platform
import subprocess
from enum import StrEnum
from pathlib import Path

from cyberaudit.core.executor import Result


class Probe(StrEnum):
    """Allowlisted probes. Each maps to one hard-coded read-only query."""

    DEFENDER = "defender"
    FIREWALL = "firewall"
    SMB1 = "smb1"
    UAC = "uac"
    NET_ACCOUNTS = "net-accounts"
    ADMINS = "admins"
    BITLOCKER = "bitlocker"
    UPDATES = "updates"
    RDP = "rdp"


_HIVE = "$b=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64');"


def _registry(
    keys: tuple[tuple[str, tuple[str, ...]], ...], pre: str = "", extra: str = ""
) -> str:
    """Build a read-only registry query returning one object of plain values.

    A missing key or value yields null, never an error. ``OpenSubKey`` is called
    with a single argument, so the key is opened read-only.
    """
    parts = [_HIVE, pre]
    props: list[str] = []
    for i, (subkey, names) in enumerate(keys):
        parts.append(f"$k{i}=$b.OpenSubKey('{subkey}');")
        props.append(f"Key{i}Exists=[bool]$k{i}")
        for j, name in enumerate(names):
            var = f"$v{i}_{j}"
            parts.append(
                f"{var}=$null;if($k{i}){{{var}=$k{i}.GetValue('{name}',$null)}};"
            )
            props.append(f"{name}={var}")
    if extra:
        props.append(extra)
    body = " ".join(part for part in parts if part)
    return body + " [pscustomobject]@{" + ";".join(props) + "}"


_QUERIES = {
    Probe.DEFENDER: (
        "Get-MpComputerStatus -ErrorAction Stop "
        "| Select-Object AntivirusEnabled,RealTimeProtectionEnabled"
    ),
    Probe.FIREWALL: (
        "Get-NetFirewallProfile -ErrorAction Stop "
        "| Select-Object Name,@{n='Enabled';e={[string]$_.Enabled}}"
    ),
    Probe.SMB1: (
        "Get-SmbServerConfiguration -ErrorAction Stop "
        "| Select-Object EnableSMB1Protocol"
    ),
    Probe.UAC: _registry(
        (
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                ("EnableLUA", "ConsentPromptBehaviorAdmin"),
            ),
        )
    ),
    # Positional, locale-independent values; labels are never parsed.
    Probe.NET_ACCOUNTS: (
        "$l=@(& ($env:SystemRoot+'\\System32\\net.exe') accounts 2>$null "
        "| Where-Object {$_ -match ':'} "
        "| ForEach-Object {($_ -split ':',2)[1].Trim()}); "
        "[pscustomobject]@{Values=$l}"
    ),
    # SID S-1-5-32-544 = local Administrators (locale-independent). Member names
    # are never collected: only the account class and source.
    Probe.ADMINS: (
        "Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop "
        "| Select-Object @{n='Class';e={[string]$_.ObjectClass}},"
        "@{n='Source';e={[string]$_.PrincipalSource}}"
    ),
    Probe.BITLOCKER: (
        "Get-BitLockerVolume -ErrorAction Stop "
        "| Select-Object @{n='VolumeType';e={[string]$_.VolumeType}},"
        "@{n='Protection';e={[string]$_.ProtectionStatus}},"
        "@{n='Status';e={[string]$_.VolumeStatus}}"
    ),
    Probe.UPDATES: _registry(
        (
            (
                r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
                ("NoAutoUpdate", "AUOptions", "UseWUServer"),
            ),
        ),
        pre="$s=Get-Service -Name wuauserv -ErrorAction SilentlyContinue;",
        extra="ServiceStartType=[string]$s.StartType",
    ),
    Probe.RDP: _registry(
        (
            (
                r"SYSTEM\CurrentControlSet\Control\Terminal Server",
                ("fDenyTSConnections",),
            ),
            (
                r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
                ("UserAuthentication",),
            ),
        )
    ),
}


def _script(probe: Probe) -> str:
    """Wrap a query so failures return only an error category, never messages."""
    return (
        "try { @("
        + _QUERIES[probe]
        + ") | ConvertTo-Json -Compress } "
        + "catch { @{ error = [string]$_.CategoryInfo.Category } "
        + "| ConvertTo-Json -Compress }"
    )


def run_probe(probe: Probe, *, timeout: float = 15) -> Result:
    """Run one allowlisted probe without shell, input or elevation."""
    if not 0 < timeout <= 30:
        raise ValueError("Invalid timeout")
    root = os.environ.get("SystemRoot")
    if platform.system() != "Windows" or not root:
        return Result("MISSING")
    exe = Path(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not exe.is_file():
        return Result("MISSING")
    cmd = [
        str(exe),
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        _script(probe),
    ]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return Result("MISSING")
    except PermissionError:
        return Result("INSUFFICIENT_PERMISSIONS")
    except subprocess.TimeoutExpired:
        return Result("TIMEOUT")
    except OSError:
        return Result("ERROR")
    if proc.returncode:
        return Result("ERROR", returncode=proc.returncode)
    return Result("OK", proc.stdout.strip(), 0)
