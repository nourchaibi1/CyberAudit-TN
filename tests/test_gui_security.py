"""Boundary tests for local files, HTTP launch and version-pinned reviews."""

import socket
from base64 import b64encode
from hashlib import sha256
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.gui import server
from cyberaudit.gui.store import Store
from cyberaudit.gui.workflow import Publication, Upload, Workflow
from cyberaudit.unified import annex
from cyberaudit.unified.frameworks import inventory


@pytest.mark.parametrize(
    "role,name,body",
    [
        ("csv", "x.csv", b"x" * 2_000_001),
        ("attachment", "x.txt", b"bad\0"),
        ("attachment", "x.pdf", b"fake"),
        ("native", "x.json", b'{"a":1,"a":2}'),
        ("scope", "x.json", b"invalid"),
        ("ancs", "x.pdf", b""),
    ],
    ids=["oversize", "binary", "fake_pdf", "duplicate_keys", "invalid_json", "empty"],
)
def test_rejected_upload(role, name, body):
    with pytest.raises(ValueError):
        Upload(role=role, name=name, content=b64encode(body).decode()).decode()


def test_personal_pdf_and_version(tmp_path, monkeypatch):
    store = Store(tmp_path)
    flow = Workflow(store, tmp_path)
    body = b"%PDF-test\n%%EOF"
    upload = Upload(role="iso", name="test.pdf", content=b64encode(body).decode())
    with pytest.raises(ValueError):
        flow.upload({}, upload)
    monkeypatch.setattr(annex, "SOURCE", sha256(body).hexdigest())
    flow.upload({}, upload)
    with pytest.raises(FileExistsError):
        flow.upload({}, upload)
    rules, meta = flow.catalog("private", True)
    assert meta["sources"]["iso"] and len(rules) == 31
    assert not any(r.link.verified for r in rules)
    legacy = inventory(flow.private)[1]
    desktop = inventory(flow.private, desktop=True)[1]
    assert desktop["ISO001@1.0.0"].revision != legacy["ISO001"].revision
    assert legacy["ISO015"] == desktop["ISO015"]


def test_local_launch(tmp_path, monkeypatch):
    import uvicorn

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    seen = []

    def fake(self, sockets):
        seen.append(sockets[0].getsockname())
        assert not self.config.proxy_headers

    monkeypatch.setattr(uvicorn.Server, "run", fake)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.listen()
        result = CliRunner().invoke(
            app, ["gui", "--port", str(port), "--no-open-browser"]
        )
        assert result.exit_code == 1
    server.launch(port, False)
    assert seen == [("127.0.0.1", port)]


def test_folder_restrictions(tmp_path):
    for name in (
        "..",
        "//network",
        "C:\\outside",
        "../../private",
        "a/b",
        "data:other",
    ):
        with pytest.raises(ValueError):
            Publication(folder=name, formats=["json"], sections=["risk"])
    store = Store(tmp_path)
    with pytest.raises(ValueError):
        store.path(
            {"id": "1" * 32},
            {"key": "2" * 32, "path": "../outside.txt", "name": "outside.txt"},
        )
    with pytest.raises(ValueError):
        store.path(
            {"id": "../folder"},
            {"key": "2" * 32, "path": "simple.txt", "name": "simple.txt"},
        )
    assert not list(Path(tmp_path).glob("*.txt"))
