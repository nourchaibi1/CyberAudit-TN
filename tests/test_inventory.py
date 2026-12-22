"""Synthetic, offline inventory and evidence tests."""

import base64
import json
from hashlib import sha256

import pytest

from cyberaudit.gui import inventory
from cyberaudit.gui.server import Backend, Command

HOST = b'<host endtime="1780000000"><status state="up"/><address addr="192.0.2.9"/><address addrtype="mac" addr="02-00-00-00-00-ab"/><hostnames><hostname name="lab.example"/></hostnames></host>'
XML = (
    b'<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap">'
    + HOST
    + b"</nmaprun>"
)


def request(body=XML):
    return dict(
        authorized=True,
        scope="single",
        report=dict(
            name="private.xml", role="nmap", content=base64.b64encode(body).decode()
        ),
    )


@pytest.fixture
def session_api(tmp_path, monkeypatch):
    backend = Backend(tmp_path / "workspace", tmp_path)
    monkeypatch.setattr(
        inventory, "dependency", lambda: dict(available=False, version=None)
    )
    current = {}

    def call(op, data=None):
        result = backend.execute(
            Command(
                op=op,
                id=current.get("id"),
                revision=current.get("revision", 0),
                data=data or {},
            )
        )
        if result.get("audit"):
            current.update(result["audit"])
        return result

    call(
        "create",
        dict(
            authorized=True,
            simulated=True,
            scope="Local demo",
            organization="Demo",
            asset="Demo",
            auditor="Demo",
        ),
    )
    return call


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<host/>",
        b"<nmaprun>",
        b'<nmaprun scanner="nmap"/>',
        XML.replace(b"192.0.2.9", b"bad"),
        XML.replace(b"up", b"down"),
        XML.replace(
            b"<!DOCTYPE nmaprun>", b'<!DOCTYPE nmaprun [<!ENTITY test "text">]>'
        ),
        XML.replace(b"<!DOCTYPE nmaprun>", b'<!DOCTYPE nmaprun SYSTEM "external">'),
        XML.replace(b"1780000000", b"bad"),
        XML.replace(HOST, HOST + b'<runstats><finished exit="error"/></runstats>'),
        pytest.param(XML + b" " * 2000000, id="oversized"),
    ],
)
def test_reject_invalid_xml(body):
    with pytest.raises(ValueError):
        inventory.parse_xml(body)


def test_authorization_and_scope(session_api):
    call = session_api
    for data in [
        dict(request(), authorized=False),
        dict(request(), authorized=1),
        request(XML.replace(HOST, HOST * 2)),
    ]:
        with pytest.raises(ValueError):
            call("network_import", data)
    with pytest.raises(ValueError):
        call("upload", request()["report"])
    with pytest.raises(ValueError):
        call("local_snapshot", dict(authorized=False))
    with pytest.raises(ValueError):
        call("local_snapshot", dict(authorized=True, target="example.invalid"))
    assert not call("open")["audit"]["files"]


def test_simulation_does_not_probe(session_api, monkeypatch):
    monkeypatch.setattr(
        inventory, "_windows", lambda *_: pytest.fail("Unexpected host access")
    )
    a = session_api("local_snapshot", dict(authorized=True))["audit"]
    assert a["interfaces"][0]["subnets"] == ["192.0.2.0/24"]
    assert len(a["assets"]) == 1
    assert a["rows"] == a["risks"] == []


def test_identity_history(session_api):
    call = session_api
    a = call("network_import", request())["audit"]
    key = next(iter(a["assets"]))
    ref = a["files"][0]
    assert ref["sha256"] == sha256(XML).hexdigest()
    assert ref["original_name"] == "private.xml"
    assert base64.b64decode(call("download", dict(key=ref["key"]))["body"]) == XML
    with pytest.raises(ValueError):
        call("network_import", request())
    more = XML.replace(
        HOST,
        HOST.replace(b"192.0.2.9", b"192.0.2.10") * 2
        + HOST.replace(b"00-ab", b"00-cd"),
    )
    updated = call("network_import", dict(request(more), scope="inventory"))["audit"]
    assert len(updated["assets"]) == 2
    history = updated["assets"][key]["history"]
    assert len(history) == 2 and history[0]["mac"] == "02:00:00:00:00:AB"
    assert history[-1]["ips"] == ["192.0.2.10"]
    snapshot = call("manifest")["audit"]
    manifest = json.loads(
        base64.b64decode(
            call("download", dict(key=snapshot["files"][-1]["key"]))["body"]
        )
    )
    assert all(x["evidence_type"] == "xml" for x in manifest["files"])


@pytest.mark.parametrize("fmt", ["csv", "json"])
def test_export_and_restore(session_api, tmp_path, fmt):
    call = session_api
    a = call("network_import", request())["audit"]
    key = next(iter(a["assets"]))
    edit = dict(
        asset=key,
        owner="=Private",
        notes="Private context",
        device="Print room",
        criticality="high",
    )
    call("asset_edit", edit)
    backup = call("backup")["backups"][0]["key"]
    call("asset_edit", dict(edit, owner="Changed"))
    call("restore", dict(key=backup, confirm=backup))
    assert call("open")["audit"]["assets"][key]["owner"] == "=Private"

    def download(mode):
        return base64.b64decode(
            call("inventory_export", dict(format=fmt, mode=mode))["body"]
        )

    masked = download("strict")
    assert b"high" in masked
    for secret in [
        b"Private",
        b"192.0.2.9",
        b"Print room",
        b"lab.example",
        b"02:00",
        b"private.xml",
    ]:
        assert secret not in masked
    assert (b"'=Private" if fmt == "csv" else b'"=Private"') in download("none")
    ref = a["files"][0]
    path = tmp_path / "workspace" / "files" / a["id"] / ref["path"]
    path.write_bytes(b"changed")
    with pytest.raises(ValueError):
        download("none")


def test_missing_fields_ipv6():
    host = b'<host><address addrtype="ipv6" addr="2001:db8::1"/></host>'
    row = inventory.parse_xml(XML.replace(HOST, host))[0]
    assert row["ips"] == ["2001:db8::1"] and row["observed"] is None
    assert not row["mac"] and not row["hostname"]


def test_preview_is_read_only_and_rejects_changes(session_api, monkeypatch):
    call = session_api
    preview = call("local_preview")
    assert preview["interfaces"][0]["subnets"] == ["192.0.2.0/24"]
    assert not call("open")["audit"]["files"]
    with pytest.raises(ValueError):
        call("local_preview", dict(target="example.invalid"))
    snapshot = inventory.local_snapshot(True)
    snapshot["interfaces"][0]["ips"] = ["198.51.100.2/24"]
    monkeypatch.setattr(inventory, "local_snapshot", lambda _: snapshot)
    with pytest.raises(ValueError):
        call("local_snapshot", dict(authorized=True, preview=preview["preview"]))
    assert not call("open")["audit"]["files"]


def test_connected_adapter_priority(session_api, monkeypatch):
    snapshot = inventory.local_snapshot(True)
    active = snapshot["interfaces"][0]
    snapshot["interfaces"].insert(
        0,
        dict(
            active,
            connected=False,
            name="Offline",
            mac="020000000002",
            ips=["198.51.100.3/24"],
        ),
    )
    snapshot["interfaces"].insert(
        1,
        dict(
            active, name="Aux", gateway=[], mac="020000000003", ips=["2001:db8::1/64"]
        ),
    )
    monkeypatch.setattr(inventory, "local_snapshot", lambda _: snapshot)
    preview = session_api("local_preview")
    audit = session_api(
        "local_snapshot", dict(authorized=True, preview=preview["preview"])
    )["audit"]
    row = next(iter(audit["assets"].values()))["history"][0]
    assert row["mac"] == active["mac"]
    assert row["ips"] == ["192.0.2.14", "2001:db8::1"]
    assert len(audit["interfaces"]) == 3


def test_no_connected_interface(session_api, monkeypatch):
    monkeypatch.setattr(
        inventory, "local_snapshot", lambda _: dict(hostname="test", interfaces=[])
    )
    with pytest.raises(ValueError):
        session_api("local_snapshot", dict(authorized=True))
    assert not session_api("open")["audit"]["files"]


def test_real_snapshot_requires_preview(monkeypatch):
    monkeypatch.setattr(
        inventory, "local_snapshot", lambda _: pytest.fail("Unexpected host access")
    )
    with pytest.raises(ValueError):
        inventory.record(
            None, {"info": {"simulated": False}}, "local_snapshot", {"authorized": True}
        )
