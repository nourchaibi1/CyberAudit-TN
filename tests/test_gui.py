"""No host probes or licensed sources needed for desktop workflow regression tests."""

import base64
import json
from io import BytesIO

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.core.executor import Result
from cyberaudit.core.platform import Environment
from cyberaudit.gui import workflow
from cyberaudit.gui.server import Backend, Command, application
from cyberaudit.gui.store import Store

INFO = dict(
    organization="Test <em>Co</em>",
    auditor="Reviewer",
    asset="Lab",
    scope="Authorized device",
    authorized=True,
    simulated=True,
)
URL = "http://127.0.0.1:8765"


def client(folder):
    return TestClient(
        application(folder / "workspace", folder, 8765, "private"),
        base_url=URL,
        headers={"X-Workspace": "private", "Origin": URL},
    )


@pytest.fixture
def ui(tmp_path):
    with client(tmp_path) as c:
        audit = {}

        def post(op, data=None, status=200, **args):
            payload = dict(
                op=op,
                data=data or {},
                id=audit.get("id"),
                revision=audit.get("revision", 0),
            )
            payload.update(args)
            r = c.post("/api", json=payload)
            assert r.status_code == status, (op, r.text[:100])
            obj = r.json()
            if status == 200 and "audit" in obj:
                audit.clear()
                audit.update(obj["audit"] or {})
            return obj

        yield post


def upload(role, path):
    return dict(
        role=role, name=path.name, content=base64.b64encode(path.read_bytes()).decode()
    )


def test_api(tmp_path):
    with client(tmp_path) as c:
        r = c.get("/")
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        assert "no-store" in r.headers["cache-control"]
        assert c.get("/docs").status_code == 404
        assert c.get("/ui/server.py").status_code == 404
        assert c.get("/ui/app.js").status_code == 200
        for headers in [
            {"Origin": "https://example.org"},
            {"host": "localhost:8765"},
            {"x-workspace": "other"},
            {"sec-fetch-site": "cross-site"},
        ]:
            assert (
                c.post("/api", json={"op": "list"}, headers=headers).status_code == 403
            )
        assert c.post("/api", content="bad").status_code == 415
        assert (
            c.post(
                "/api",
                content=b'{"op":"list","op":"open"}',
                headers={"content-type": "application/json"},
            ).status_code
            == 400
        )
        assert (
            c.post(
                "/api", json={"op": "list"}, headers={"Content-Length": "20000000"}
            ).status_code
            == 413
        )
        assert c.post("/api", json={"op": "open", "id": "../secret"}).status_code == 422
        assert c.post("/api", json={"op": "shutdown"}).json()["closed"]


def test_migration_persistence(ui, tmp_path):
    ui("create", dict(INFO, authorized=False), 422)
    a = ui("create", INFO)["audit"]
    ui("scan", {"code": "win-uac", "new": True}, 422)
    ui("note", {"mapping": "HK01", "note": "review"}, 422, revision=0)
    ui("note", {"mapping": "HK01", "note": "review"})
    ui("settings", dict(source="none", lang="fr"))
    other = Backend(tmp_path / "workspace", tmp_path)
    state = other.execute(Command(op="open", id=a["id"]))
    assert state["settings"]["lang"] == "fr"
    assert state["audit"]["reviews"]["HK01"] == "review"
    assert not any(x["verified"] for x in state["catalog"]["rules"])
    with other.store.transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone() == (1,)
        db.execute("PRAGMA user_version=10")
    with pytest.raises(ValueError):
        Store(tmp_path / "workspace")


def test_native_selection(ui, monkeypatch):
    seen = []

    def fake(probe):
        seen.append(probe)
        return Result("INSUFFICIENT_PERMISSIONS")

    monkeypatch.setattr(
        workflow,
        "detect",
        lambda: Environment(
            system="Windows", release="11", python="3", architecture="AMD64"
        ),
    )
    monkeypatch.setattr(workflow, "run_probe", fake)
    ui("create", dict(INFO, simulated=False))
    ui("scan", dict(code="other", new=True), 422)
    for i, code in enumerate(workflow.REGISTRY):
        a = ui("scan", dict(code=code, new=i == 0))["audit"]
        assert len(a["rows"]) == i + 1
        assert all(r["validation"] == "evidence" for r in a["risks"])
        if not i:
            ui("report", dict(formats=["html", "pdf"], sections=["technical"]))
    assert len(seen) == 10
    ui("scan", dict(code=code, new=False), 422)
    ui("report", dict(formats=["json"], sections=["mapping"], folder="../bad"), 422)


@pytest.mark.parametrize(
    "name", ["../../bad.csv", "bad.exe", "bad.html", "x.json", "x.pdf", "C:foo.csv"]
)
def test_bad_file(ui, name):
    ui("create", INFO)
    ui("upload", dict(name=name, role="csv", content="YWJj"), 422)
    assert not ui("open")["audit"]["files"]


def test_integrity_recovery(ui, tmp_path):
    a = ui("create", INFO)["audit"]
    path = tmp_path / "note.txt"
    path.write_text("evidence")
    a = ui("upload", upload("attachment", path))["audit"]
    ref = a["files"][0]
    obj = tmp_path / "workspace" / "files" / a["id"] / ref["path"]
    ui("manifest")
    snapshot = ui("backup")["backups"][0]["key"]
    obj.write_text("changed")
    assert ui("verify")["audit"]["integrity"][ref["key"]] == "modified"
    ui("download", dict(key=ref["key"]), 422)
    ui("restore", dict(key=snapshot, confirm=snapshot), 422)
    obj.unlink()
    assert ui("verify")["audit"]["integrity"][ref["key"]] == "missing"
    ui("restore", dict(key=snapshot, confirm=snapshot))
    ui("open", id=a["id"])
    assert obj.read_text() == "evidence"
    ui("delete", dict(key=a["id"], confirm=snapshot), 422)
    assert not ui("delete", dict(key=a["id"], confirm=a["id"]))["audits"]
    assert not obj.exists()
    ui("restore", dict(key=snapshot, confirm=snapshot))
    assert ui("open", id=a["id"])["audit"]["files"][0]["key"] == ref["key"]


def test_corrupt_backup_leaves_missing_evidence_untouched(ui, tmp_path):
    ui("create", INFO)
    for name in ("first.txt", "second.txt"):
        path = tmp_path / name
        path.write_text(name)
        audit = ui("upload", upload("attachment", path))["audit"]
    key = ui("backup")["backups"][0]["key"]
    root = tmp_path / "workspace"
    backup = root / "backups" / key
    first, second = audit["files"]
    original = root / "files" / audit["id"] / first["path"]
    original.unlink()
    (backup / second["key"]).write_bytes(b"corrupt")
    ui("restore", dict(key=key, confirm=key), 422)
    assert not original.exists()
    (backup / "snapshot.json").write_bytes(b"{}")
    ui("restore", dict(key=key, confirm=key), 422)
    (backup / "complete").unlink()
    assert not ui("list", id=None)["backups"]


def test_full_workflow(ui, session):
    scope, pin, native, csv = session
    scope.write_bytes(b"\xef\xbb\xbf" + scope.read_bytes())
    from hashlib import sha256

    pin = sha256(scope.read_bytes()).hexdigest()
    ui("create", INFO)
    for role, path in [("native", native), ("csv", csv), ("scope", scope)]:
        a = ui("upload", upload(role, path))["audit"]
    assert len(a["rows"]) == 10 and len(a["preview"]) == 8
    assert any(r["duplicate_of"] for r in a["preview"])
    assert any(r["conflict"] for r in a["preview"])
    ui("combine", dict(pin="0" * 64), 422)
    a = ui("combine", dict(pin=pin))["audit"]
    assert len(a["rows"]) == 18 and len(a["risks"]) == 10
    assert all(
        link["conclusion"] == "MANUAL_REVIEW" for r in a["rows"] for link in r["links"]
    )
    first = a["risks"][0]["id"]
    blocked = a["risks"][-1]["id"]

    def save(risk, status=200, **kw):
        return ui("save", dict(risk=risk, draft=kw), status)

    save(blocked, 422, impact=1)
    save(first, 422, impact=6)
    save(first, 422, progress="closed")
    save(first, 422, validation="validated")
    assert not save(first, likelihood=4)["audit"]["risks"][0]["score"]
    fields = dict(
        impact=5,
        likelihood=4,
        rationale="private context",
        owner="secret owner",
        target="2028-01-01",
    )
    assert save(first, **fields)["audit"]["risks"][0]["severity"] == "critical"
    result = save(
        first,
        **fields,
        progress="closed",
        notes="private closure",
        validation="validated",
    )
    assert result["history"][0]["detail"]["before"]["progress"] == "open"
    assert result["audit"]["risks"][0]["validation"] == "validated"
    for mode in ("strict", "targeted", "none"):
        opts = dict(
            formats=["html", "pdf", "json", "csv"],
            sections=["technical", "risk", "mapping"],
            mode=mode,
            terms=["secret owner"],
        )
        a = ui("report", opts)["audit"]
        for ref in a["files"][-7:]:
            body = base64.b64decode(ui("download", dict(key=ref["key"]))["body"])
            if ref["name"].endswith(".pdf"):
                body = " ".join(
                    p.extract_text() for p in PdfReader(BytesIO(body)).pages
                ).encode()
            if ref["name"] == "register.json":
                assert json.loads(body)["register"][0]["progress"] == "closed"
                assert (b"private closure" in body) == (mode == "none")
            if mode != "none":
                assert b"secret owner" not in body and b"private closure" not in body


def test_gui_cli():
    result = CliRunner().invoke(app, ["gui", "--help"])
    assert result.exit_code == 0 and "loopback" in result.output
    assert CliRunner().invoke(app, ["gui", "--port", "0"]).exit_code != 0


def test_upload_names_stay_private(ui, session, tmp_path):
    scope, pin, native, csv = session
    state = ui("create", INFO)
    assert "path" not in state
    note = tmp_path / "internal-note.txt"
    note.write_text("Simulated")
    for role, source in (
        ("native", native),
        ("csv", csv),
        ("scope", scope),
        ("attachment", note),
    ):
        data = upload(role, source)
        data["name"] = "private-label-" + source.name
        ref = ui("upload", data)["audit"]["files"][-1]
        assert ref["original_name"] == data["name"]
        assert "private-label-" not in ref["path"]
        saved = ui("download", dict(key=ref["key"]))
        assert base64.b64decode(saved["body"]) == source.read_bytes()
    ui("combine", dict(pin=pin))
    audit = ui("report", dict(formats=["json", "csv"], sections=["risk"]))["audit"]
    for ref in audit["files"][4:]:
        saved = ui("download", dict(key=ref["key"]))
        assert b"private-label-" not in base64.b64decode(saved["body"])


def test_source_indicators_do_not_approve_rules(tmp_path, monkeypatch):
    from hashlib import sha256

    from cyberaudit.unified import annex

    flow = workflow.Workflow(Store(tmp_path), tmp_path)
    path = flow.private / workflow.PDF_NAMES["iso"]
    assert flow.catalog("private")[1]["integrity"]["iso"] == "absent"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"simulated")
    assert flow.catalog("private")[1]["integrity"]["iso"] == "mismatch"
    monkeypatch.setattr(annex, "SOURCE", sha256(path.read_bytes()).hexdigest())
    rules, meta = flow.catalog("private")
    assert meta["integrity"]["iso"] == "ok"
    assert meta["expected"]["iso"] == annex.SOURCE
    assert len(rules) == 31 and not any(r.link.verified for r in rules)


def test_scan_history_preserves_actual_status(ui, monkeypatch):
    monkeypatch.setattr(
        workflow,
        "detect",
        lambda: Environment(
            system="Windows", release="11", python="3", architecture="AMD64"
        ),
    )
    monkeypatch.setattr(
        workflow, "run_probe", lambda _: Result("INSUFFICIENT_PERMISSIONS")
    )
    ui("create", dict(INFO, simulated=False))
    code = next(iter(workflow.REGISTRY))
    state = ui("scan", dict(code=code, new=True))
    assert state["history"][0]["detail"]["status"] == "INSUFFICIENT_PERMISSIONS"
    assert state["audit"]["rows"][0]["status"] == "INSUFFICIENT_PERMISSIONS"
