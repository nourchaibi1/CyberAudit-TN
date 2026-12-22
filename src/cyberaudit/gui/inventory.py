"""Passive, audit-local asset inventory. No targets or collector commands."""

from __future__ import annotations

import csv
import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from base64 import b64encode
from datetime import UTC, datetime
from functools import lru_cache
from io import StringIO
from ipaddress import ip_address, ip_interface
from pathlib import Path
from typing import Literal

from pydantic import Field, StrictBool

from cyberaudit.evidence.integrity import Fingerprint, Frozen

from .store import State, Store, now, uid
from .workflow import Key, Upload


class Permission(Frozen):
    authorized: StrictBool


class LocalApproval(Permission):
    preview: str | None = Field(default=None, pattern="^[a-f0-9]{64}$")


class ImportRequest(Permission):
    report: Upload
    scope: Literal["single", "inventory"]


class Annotation(Frozen):
    asset: Key
    owner: str = Field(max_length=120)
    device: str = Field(max_length=80)
    criticality: Literal["unknown", "low", "medium", "high", "critical"]
    notes: str = Field(max_length=400)


class Export(Frozen):
    format: Literal["json", "csv"]
    mode: Literal["strict", "none"]


def _windows(query: str) -> str:
    exe = (
        Path(os.environ["SystemRoot"])
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    try:
        return subprocess.run(
            [
                str(exe),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
                + query,
            ],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=12,
            encoding="utf-8-sig",
        ).stdout.strip()
    except subprocess.SubprocessError as exc:
        raise ValueError("Local information unavailable") from exc


@lru_cache(maxsize=1)
def dependency() -> State:
    """Inspect installed file metadata only. Never execute an Nmap binary."""
    if os.name == "nt":
        try:
            raw = _windows(
                r"""
            foreach ($dir in @(${env:ProgramFiles(x86)},$env:ProgramFiles)) {
              if ($dir) {
                $path=Join-Path $dir 'Nmap\nmap.exe'
                if (Test-Path -LiteralPath $path -PathType Leaf) {
                  (Get-Item -LiteralPath $path).VersionInfo.FileVersion
                  break
                }
              }
            }
            """
            )
            if re.fullmatch(r"\d+(?:\.\d+){1,3}", raw):
                return {"available": True, "version": raw}
        except (ValueError, OSError, KeyError):
            pass
    return {"available": False, "version": None}


def local_snapshot(simulated: bool) -> State:
    if simulated:
        return dict(
            hostname="lab-ws-01.example",
            interfaces=[
                dict(
                    name="Ethernet",
                    connected=True,
                    connection="Ethernet",
                    ips=["192.0.2.14/24"],
                    mac="02:00:00:00:01:14",
                    gateway=["192.0.2.1"],
                    dns=["192.0.2.53"],
                )
            ],
        )
    if os.name != "nt":
        raise ValueError
    raw = _windows(r"""
    $rows=@(foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
      if ($nic.NetworkInterfaceType -eq 'Loopback') {continue}
      $p=$nic.GetIPProperties()
      [pscustomobject]@{
       name=$nic.Name;connection=$nic.NetworkInterfaceType.ToString()
       connected=($nic.OperationalStatus -eq 'Up')
       mac=$nic.GetPhysicalAddress().ToString()
       ips=@($p.UnicastAddresses | ForEach-Object { $_.Address.ToString()+'/'+$_.PrefixLength })
       gateway=@($p.GatewayAddresses | ForEach-Object { $_.Address.ToString() })
       dns=@($p.DnsAddresses | ForEach-Object { $_.ToString() })
      }
    })
    [pscustomobject]@{hostname=[Environment]::MachineName;interfaces=$rows} | ConvertTo-Json -Depth 5 -Compress
    """)
    snapshot: State = json.loads(raw)
    return snapshot


def mac_address(value: str) -> str:
    digits = value.replace(":", "").replace("-", "").upper()
    if not re.fullmatch("[A-F0-9]{12}", digits) or digits in {"0" * 12, "F" * 12}:
        return ""
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def preview_local(a: State) -> State:
    """Read local settings without writing evidence or looking up peers."""
    snapshot = local_snapshot(a["info"]["simulated"])
    for nic in snapshot["interfaces"]:
        nic["subnets"] = list(
            dict.fromkeys(str(ip_interface(ip).network) for ip in nic["ips"])
        )
        nic["mac"] = mac_address(nic["mac"])
    # Interface enumeration order does not establish the default connection.
    snapshot["interfaces"].sort(
        key=lambda n: (not n["connected"], not n["gateway"], n["name"])
    )
    encoded = json.dumps([a["id"], a["revision"], snapshot], sort_keys=True).encode()
    return dict(**snapshot, preview=Fingerprint.of(encoded).sha256)


def parse_xml(body: bytes) -> list[State]:
    # Nmap emits a bare doctype. Reject other DTDs, custom entities and alternate
    # encodings before parsing. Ignore processing instructions and script output.
    text = body.decode("utf-8-sig")
    if (
        len(body) > 2_000_000
        or "\0" in text
        or re.search(r"<!ENTITY|<!DOCTYPE(?!\s+nmaprun\s*>)", text, re.I)
    ):
        raise ValueError
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError from exc
    if root.tag != "nmaprun" or root.get("scanner") != "nmap":
        raise ValueError
    finished = root.find("runstats/finished")
    if finished is not None and finished.get("exit", "success") != "success":
        raise ValueError
    rows: list[State] = []
    for host in root.findall("host"):
        status = host.find("status")
        state = status.get("state", "unknown") if status is not None else "unknown"
        if state == "down":
            continue
        ips = []
        mac = ""
        for addr in host.findall("address"):
            value = addr.get("addr", "")
            kind = addr.get("addrtype", "ipv4")
            if kind == "mac":
                mac = mac_address(value)
            elif kind in ("ipv4", "ipv6"):
                ip = ip_address(value)
                if kind != f"ipv{ip.version}" or "%" in value:
                    raise ValueError
                ips.append(str(ip))
        name = host.find("hostnames/hostname")
        hostname = name.get("name", "").strip() if name is not None else ""
        if len(hostname) > 255 or len(ips) > 32 or not (ips or mac or hostname):
            raise ValueError
        stamp = host.get("endtime") or host.get("starttime") or root.get("start")
        if stamp and not re.fullmatch(r"[0-9]{1,10}", stamp):
            raise ValueError
        rows.append(
            dict(
                ips=list(dict.fromkeys(ips)),
                mac=mac,
                hostname=hostname,
                observed=datetime.fromtimestamp(int(stamp), UTC).isoformat()
                if stamp
                else None,
                status=state if state in {"up", "unknown"} else "unknown",
            )
        )
        if len(rows) > 1000:
            raise ValueError
    if not rows:
        raise ValueError
    return rows


def record(store: Store, a: State, op: str, data: State) -> State:
    scope: str
    if op == "network_import":
        req = ImportRequest.model_validate(data)
        if not req.authorized or req.report.role != "nmap":
            raise ValueError
        body, _ = req.report.decode()
        observations = parse_xml(body)
        if req.scope == "single" and len(observations) != 1:
            raise ValueError
        digest = Fingerprint.of(body).sha256
        if any(f["kind"] == "nmap" and f["sha256"] == digest for f in a["files"]):
            raise ValueError("Duplicate report")
        kind = "nmap"
        scope = req.scope
        filename = req.report.name
        suffix = ".xml"
    else:
        approval = LocalApproval.model_validate(data)
        if not approval.authorized or (
            not a["info"]["simulated"] and not approval.preview
        ):
            raise ValueError
        snapshot = preview_local(a)
        fingerprint = snapshot.pop("preview")
        if approval.preview and approval.preview != fingerprint:
            raise ValueError("Local settings changed")
        connected = [n for n in snapshot["interfaces"] if n["connected"] and n["ips"]]
        if not connected:
            raise ValueError("No connected interfaces")
        stamp = now()
        snapshot.update(observed=stamp, simulated=a["info"]["simulated"])
        body = json.dumps(snapshot, ensure_ascii=False).encode()
        ips = list(
            dict.fromkeys(
                str(ip_interface(v).ip) for nic in connected for v in nic["ips"]
            )
        )
        a["interfaces"] = snapshot["interfaces"]
        observations = [
            dict(
                ips=ips,
                mac=connected[0]["mac"],
                hostname=snapshot["hostname"],
                observed=stamp,
                status="local",
            )
        ]
        kind = scope = "local"
        filename = ""
        suffix = ".json"
    assets: State = a.setdefault("assets", {})
    if sum(len(v["history"]) for v in assets.values()) + len(observations) > 5000:
        raise ValueError
    ref = store.put(a, kind + "-" + uid() + suffix, body, kind)
    if filename:
        ref["original_name"] = filename
    ref.update(count=len(observations), scope=scope)
    if kind == "local":
        a["local_ref"] = ref["key"]
    # Never merge different MAC addresses merely because an IP was reassigned.
    index = {item["identity"]: item for item in assets.values()}
    for row in observations:
        identity = row["mac"] or json.dumps(
            [sorted(row["ips"]), row["hostname"].casefold()]
        )
        if identity not in index:
            key = uid()
            assets[key] = index[identity] = dict(
                id=key,
                identity=identity,
                history=[],
                owner="",
                device="",
                notes="",
                criticality="unknown",
            )
        item = index[identity]
        row.update(source=kind, ref=ref["key"])
        if row not in item["history"]:
            item["history"].append(row)
    return dict(count=len(observations), scope=scope)


def annotate(a: State, data: State) -> State:
    edit = Annotation.model_validate(data)
    item = a["assets"][edit.asset]
    values = edit.model_dump(exclude={"asset"})
    before = {k: item[k] for k in values}
    item.update(values)
    return dict(asset=edit.asset, previous=before, updated=values)


def export_inventory(store: Store, a: State, data: State) -> State:
    opt = Export.model_validate(data)
    assets = a.get("assets", {})
    if not assets:
        raise ValueError
    files = {f["key"]: f for f in a["files"]}
    for key in {r["ref"] for asset in assets.values() for r in asset["history"]}:
        store.read(a, key)
    records = []
    for number, item in enumerate(assets.values(), 1):
        row = item["history"][-1]
        fields = dict(
            asset=number,
            simulated=a["info"]["simulated"],
            mode=opt.mode,
            source=row["source"],
            status=row["status"],
            criticality=item["criticality"],
            observations=len(item["history"]),
        )
        if opt.mode == "none":
            fields.update(
                ip=", ".join(row["ips"]),
                mac=row["mac"],
                hostname=row["hostname"],
                observed=row["observed"],
                sha256=files[row["ref"]]["sha256"],
                **{k: item[k] for k in ("device", "owner", "notes")},
            )
        records.append(
            {k: v if v not in ("", None) else "unknown" for k, v in fields.items()}
        )
    if opt.format == "json":
        body = json.dumps(records, ensure_ascii=False, indent=2).encode()
    else:
        stream = StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(records[0])
        for record in records:
            writer.writerow(
                "'" + str(v) if str(v).lstrip().startswith(("=", "+", "-", "@")) else v
                for v in record.values()
            )
        body = stream.getvalue().encode("utf-8-sig")
    return dict(
        name=f"inventory-{opt.mode}.{opt.format}", body=b64encode(body).decode()
    )
