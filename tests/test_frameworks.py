"""Synthetic decisions and private source substitutes. No real owner approvals."""

import hashlib
import json
from datetime import UTC, datetime
from io import BytesIO

import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.compliance import load_catalog
from cyberaudit.evidence.redaction import Policy
from cyberaudit.unified import frameworks as fw
from cyberaudit.unified.assemble import assemble, sanitize
from cyberaudit.unified.models import Dataset
from cyberaudit.unified.presentation import View, render


def save(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf8")


def approve(state):
    return dict(
        revision=state.revision,
        decision="approve",
        note="Synthetic test",
        decided_at=datetime.now(UTC).isoformat(),
    )


def test_extension_decisions(tmp_path, monkeypatch):
    root = tmp_path
    pdf = root / "ancs/ANCS_Referentiel_Audit_v3.1.pdf"
    pdf.parent.mkdir()
    pdf.write_bytes(b"synthetic ANCS substitute")
    kb = load_catalog()
    monkeypatch.setattr(
        fw,
        "load_catalog",
        lambda: kb.model_copy(
            update={
                "source": kb.source.model_copy(
                    update={"sha256": hashlib.sha256(pdf.read_bytes()).hexdigest()}
                )
            }
        ),
    )
    rules, states = fw.inventory(root)
    assert len(rules) == 16 and not any(link.link.verified for link in rules)
    ledger = root / "review/extensions.json"
    decisions = {k: approve(states[k]) for k in ("HK05", "HK01", "8.15")}
    save(ledger, dict(verification=decisions))
    _, updated = fw.inventory(root)
    assert updated["HK05"].verified and not updated["HK01"].verified
    assert not updated["M01"].verified
    decisions["8.15"]["decision"] = "revoke"
    save(ledger, dict(verification=decisions))
    assert not fw.inventory(root)[1]["HK05"].verified
    decisions["8.15"]["decision"] = "approve"
    decisions["HK05"]["revision"] = "0" * 64
    save(ledger, dict(verification=decisions))
    assert not fw.inventory(root)[1]["HK05"].verified
    pdf.write_bytes(b"changed")
    assert not fw.inventory(root)[1]["8.15"].verified


def test_many_to_many(session):
    bundle, _ = assemble(*session)
    rules, states = fw.inventory(None)
    mapped = fw.map_session(bundle, rules)
    assert len(states) == 26
    assert [link.id for link in mapped.rows[10].links] == ["HK01", "HK04"]
    assert {
        r.control for r in mapped.rows if any(link.ref == "8.7" for link in r.links)
    } == {
        "win-defender",
        "4407",
        "4411",
        "4415",
    }
    assert all(
        link.conclusion == "MANUAL_REVIEW" for r in mapped.rows for link in r.links
    )
    assert all(not link.verified for r in mapped.rows for link in r.links)
    assert mapped.rows[12].status == "NOT_ASSESSED"
    assert (
        not fw.map_session(bundle.model_copy(update={"baseline": "f" * 64}), rules)
        .rows[10]
        .links
    )
    assert fw.map_session(bundle, []).rows == bundle.rows
    assert Dataset.model_validate_json(mapped.model_dump_json()) == mapped
    files = render(mapped, "fr")
    assert b'href="#fr-HK04"' in files["audit.html"]
    for code in ("fr", "en"):
        doc = PdfReader(BytesIO(files[code + ".pdf"]))
        assert any(page.get("/Annots") for page in doc.pages)
        assert "HK05" in " ".join(p.extract_text() for p in doc.pages)


def test_iso_pending(tmp_path):
    assert not any(r.link.framework == "ISO" for r in fw.inventory(tmp_path)[0])
    save(
        tmp_path / "iso/catalog.json",
        dict(edition="ISO/IEC 27001:2022 Annex A", sha256="a" * 64, entries=[]),
    )
    result = CliRunner().invoke(
        app, ["unified", "frameworks", "--sources", str(tmp_path), "--revisions"]
    )
    assert result.exit_code == 0 and "ISO: 0 verified, 0 draft" in result.output
    assert "HK01" in result.output
    save(
        tmp_path / "iso/catalog.json",
        dict(edition="ISO/IEC 27002:2022", sha256="a" * 64, entries=[]),
    )
    with pytest.raises(ValueError):
        fw.inventory(tmp_path)


def test_abstract_second_framework(session, monkeypatch):
    # A placeholder exercises code paths without asserting any ISO reference.
    bundle, _ = assemble(*session)
    root = session[0].parent
    stub = root / "iso/ISO27001-2022.pdf"
    stub.parent.mkdir()
    stub.write_bytes(b"synthetic source substitute")
    entry = fw.ISOEntry.model_construct(
        id="ISO000",
        ref="SYNTHETIC",
        page=1,
        control="win-defender",
        provider="native",
        version="0.6.0",
        baseline=None,
        relevance="supporting",
        rationale="synthetic-private",
        limits="limited",
        applicability="test",
    )
    catalog = fw.ISOCatalog.model_construct(
        edition="synthetic",
        entries=(entry,),
        sha256=hashlib.sha256(stub.read_bytes()).hexdigest(),
    )
    save(root / "iso/catalog.json", {})
    monkeypatch.setattr(fw.ISOCatalog, "model_validate", lambda *_: catalog)
    rules, states = fw.inventory(root)
    rows = fw.map_session(bundle, rules)
    assert {link.framework for link in rows.rows[0].links} == {"ISO", "ANCS"}
    assert "1" in View(rows, "fr").frameworks["ISO"]
    assert "synthetic-private" not in sanitize(rows, Policy()).model_dump_json()
    assert not states["ISO000"].verified
    stub.write_bytes(b"changed")
    assert "ISO000" not in fw.inventory(root)[1]


@pytest.mark.parametrize(
    "key,bad",
    [
        ("session", "bad"),
        ("uid", "bad"),
        ("source", "a" * 64),
        ("duplicate_of", "missing"),
    ],
)
def test_dataset_rejects_inconsistent_rows(session, key, bad):
    data = assemble(*session)[0].model_dump(mode="json")
    data["rows"][0][key] = bad
    with pytest.raises(ValueError):
        Dataset.model_validate(data)


@pytest.mark.parametrize(
    "column,value",
    [
        ("Timestamp", "2020-01-01T00:00:00Z"),
        ("Hostname", "other"),
        ("Baseline", "mismatch"),
    ],
)
def test_derivative_conflicts(session, column, value):
    scope, _, native, csv = session
    lines = csv.read_text().splitlines()
    csv.write_text(
        "\n".join(
            line + "," + (column if i == 0 else value) for i, line in enumerate(lines)
        )
    )
    data = json.loads(scope.read_bytes())
    data["hardeningkitty"]["sha256"] = hashlib.sha256(csv.read_bytes()).hexdigest()
    save(scope, data)
    with pytest.raises(ValueError):
        assemble(scope, hashlib.sha256(scope.read_bytes()).hexdigest(), native, csv)


def test_escaping_and_chart(session):
    b, _ = assemble(*session)
    row = b.rows[10].model_copy(
        update={"name": "<script>alert(1)</script>", "domain": '"><svg onload=x>'}
    )
    b = b.model_copy(update={"rows": (*b.rows[:10], row, *b.rows[11:])})
    html = render(b, "en")["audit.html"]
    assert b"<svg onload" not in html and b"&lt;script&gt;" in html
    assert html.count(b'data-key="PASS"><span>6</span>') == 2
    assert html.count(b'data-key="FAIL"><span>2</span>') == 2
