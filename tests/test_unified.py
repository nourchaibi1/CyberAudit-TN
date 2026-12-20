"""Only synthetic evidence, including simulated scope attestations."""

import hashlib
import json
from base64 import b64encode
from collections import Counter
from io import BytesIO

import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.evidence.redaction import Policy
from cyberaudit.integrations import dependency
from cyberaudit.unified.assemble import assemble, sanitize
from cyberaudit.unified.presentation import View, render


def change(path, value):
    body = json.dumps(value).encode()
    path.write_bytes(body)
    return hashlib.sha256(body).hexdigest()


@pytest.mark.parametrize(
    "field,bad",
    [
        ("asset", "40000000-0000-4000-8000-000000000004"),
        ("profile", "40000000-0000-4000-8000-000000000004"),
        ("session", "40000000-0000-4000-8000-000000000004"),
        ("start", "2026-05-12T09:29:00Z"),
        ("end", "2026-05-12T09:48:00Z"),
        ("start", "2026-05-12T09:35:00"),
        ("simulated", False),
        ("mode", "Config"),
        ("scope", "windows-device"),
        ("records", 1),
        ("sha256", "1" * 64),
        ("version", "1.0.0"),
        ("baseline", "0" * 64),
    ],
)
def test_scope(session, field, bad):
    path, _, native, csv = session
    spec = json.loads(path.read_bytes())
    spec["hardeningkitty"][field] = bad
    with pytest.raises(ValueError):
        assemble(path, change(path, spec), native, csv)


@pytest.mark.parametrize(
    "field", ["native", "scope", "csv", "attestation", "native_time", "session"]
)
def test_modified(session, field):
    scope, pin, native, csv = session
    spec = json.loads(scope.read_bytes())
    if field in ("native", "scope", "csv"):
        path = {"native": native, "scope": scope, "csv": csv}[field]
        path.write_bytes(path.read_bytes() + b" ")
    else:
        if field == "attestation":
            spec["authorized"] = False
        else:
            data = json.loads(native.read_bytes())
            if field == "native_time":
                data["native"][0]["collected_at"] = "2027-01-01T00:00:00Z"
            else:
                data["session"]["simulated"] = False
            spec["native"]["sha256"] = change(native, data)
        pin = change(scope, spec)
    with pytest.raises(ValueError):
        assemble(scope, pin, native, csv)


def test_reconcile(session):
    bundle, records = assemble(*session)
    assert len(records) == 3 and len(bundle.counted) == 17 and len(bundle.rows) == 18
    assert len({r.uid for r in bundle.rows}) == 18
    a, b, c, d, e, f, g, h = bundle.rows[10:]
    assert a.priority and b.status == "PASS"
    assert (
        c.status == "NOT_ASSESSED"
        and d.status == "MANUAL_REVIEW"
        and c.verdict == d.verdict == "Failed"
    )
    assert e.overlap == "win-firewall" and f.duplicate_of == e.uid
    assert g.conflict == h.conflict == g.uid and g.status == h.status == "MANUAL_REVIEW"
    assert g.verdict != h.verdict and not g.priority
    view = View(bundle, "en")
    assert view.counts == Counter(r.status for r in bundle.assessments)
    assert view.counts["MANUAL_REVIEW"] == 4
    # Three native network checks and one imported record after reconciliation.
    assert view.domains.total() == 16 and view.domains["Network"] == 4
    fr = View(bundle, "fr")
    assert fr.domains["Réseau"] == 4 and fr.domains["Accès"] == 1
    assert fr.counts == view.counts


def test_redacted_dashboard(session):
    bundle, _ = assemble(*session)
    redacted = sanitize(bundle, Policy())
    files = render(redacted, "fr")
    html = files["audit.html"]
    assert b'lang="fr"' in html and html.count(b"<details ") == 36
    for lang in ("en", "fr"):
        pdf = files[lang + ".pdf"]
        assert b64encode(pdf) in html
        text = " ".join(p.extract_text() for p in PdfReader(BytesIO(pdf)).pages)
        for private in (
            bundle.asset,
            bundle.profile,
            "Example policy",
            "Real-time protection: enabled",
        ):
            assert private not in text and private.encode() not in html
        assert "[REDACTED]" in text
        assert ("Simulated data" if lang == "en" else "Données simulées") in text
    assert not redacted.rows[10].name == bundle.rows[10].name


def test_dependency(tmp_path, monkeypatch):
    runner = CliRunner()
    args = ["integrations", "check", "--root", str(tmp_path)]
    assert runner.invoke(app, args).exit_code
    p = tmp_path / "LICENSE"
    p.write_bytes(b"simulation")
    monkeypatch.setattr(
        dependency, "PINS", {"LICENSE": hashlib.sha256(p.read_bytes()).hexdigest()}
    )
    assert runner.invoke(app, args).exit_code == 0
    p.write_bytes(b"changed")
    assert runner.invoke(app, args).exit_code


def test_minimal_dataset_and_errors(session, monkeypatch):
    from cyberaudit.unified import cli

    scope, pin, native, csv = session
    folder = scope.parent / "minimal"
    runner = CliRunner()
    args = [
        "--scope",
        str(scope),
        "--trusted-sha256",
        pin,
        "--native",
        str(native),
        "--csv",
        str(csv),
    ]
    cmd = ["unified", "build", *args, "--output-dir", str(folder), "--dataset-only"]
    assert runner.invoke(app, cmd).exit_code == 0
    assert [p.name for p in folder.iterdir()] == ["session.json"]
    assert json.loads((folder / "session.json").read_bytes())["redaction"] == "none"
    assert runner.invoke(app, ["unified", "frameworks"]).exit_code == 0
    original = json.loads(scope.read_bytes())
    original["native"]["asset"] = original["hardeningkitty"]["asset"] = original[
        "native"
    ]["profile"]
    assert change(scope, original) != pin
    assert (
        "digest mismatch" in runner.invoke(app, ["unified", "validate", *args]).output
    )
    args[3] = change(scope, original)
    assert "Invalid scope" in runner.invoke(app, ["unified", "validate", *args]).output

    def denied(_):
        raise PermissionError("do not echo")

    monkeypatch.setattr(cli, "inventory", denied)
    error = runner.invoke(app, ["unified", "frameworks"])
    assert "Permission denied" in error.output and "do not echo" not in error.output


@pytest.mark.parametrize(
    "old,new",
    [
        (b"Failed,High,False", b"Failed,High,"),
        (b"9002,Access,Example policy,Passed", b"9002,Access,Other policy,Passed"),
    ],
)
def test_incomplete_and_non_equivalent_rows(session, old, new):
    scope, _, native, csv = session
    spec = json.loads(scope.read_bytes())
    csv.write_bytes(csv.read_bytes().replace(old, new))
    spec["hardeningkitty"]["sha256"] = hashlib.sha256(csv.read_bytes()).hexdigest()
    pin = change(scope, spec)
    if new.endswith(b","):
        with pytest.raises(ValueError, match="default indicator"):
            assemble(scope, pin, native, csv)
    else:
        bundle, _ = assemble(scope, pin, native, csv)
        assert len(bundle.assessments) == 17
        assert all(r.overlap and not r.conflict for r in bundle.rows[-2:])


def test_group_links_and_long_evidence(session):
    from cyberaudit.unified.models import Dataset

    bundle, _ = assemble(*session)
    with pytest.raises(ValueError, match="Two providers"):
        Dataset.model_validate({**bundle.model_dump(), "rows": bundle.rows[:10]})
    broken = bundle.rows[-1].model_copy(update={"conflict": bundle.rows[0].uid})
    with pytest.raises(ValueError, match="Invalid conflict"):
        Dataset.model_validate(
            {**bundle.model_dump(), "rows": (*bundle.rows[:-1], broken)}
        )
    long = bundle.rows[0].model_copy(update={"observed": "W" * 8100})
    unflagged = bundle.model_copy(
        update={"rows": (long, *bundle.rows[1:]), "language_warning": False}
    )
    rendered = render(unflagged, "en")
    assert b"Check language-dependent" not in rendered["audit.html"]
    assert len(PdfReader(BytesIO(rendered["en.pdf"])).pages) > 6


def test_cli_session(session):
    path, pin, native, csv = session
    folder = path.parent / "out"
    args = [
        "--scope",
        str(path),
        "--trusted-sha256",
        pin,
        "--native",
        str(native),
        "--csv",
        str(csv),
    ]
    runner = CliRunner()
    assert runner.invoke(app, ["unified", "validate", *args]).exit_code == 0
    create = ["unified", "build", *args, "--output-dir", str(folder), "--redact"]
    assert runner.invoke(app, create).exit_code == 0
    assert runner.invoke(app, create).exit_code
    verify = [
        "evidence",
        "verify",
        "--manifest",
        str(path.parent / "out-manifest.json"),
    ]
    assert runner.invoke(app, verify).exit_code == 0
    csv.write_bytes(b"modified")
    assert runner.invoke(app, verify).exit_code
    assert runner.invoke(app, ["unified", "validate", *args]).exit_code
