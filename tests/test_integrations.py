"""Synthetic CSV only. No live Windows assessment or third-party tool."""

import hashlib
import io
import json

import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.evidence.redaction import MASK, Policy
from cyberaudit.integrations.registry import ingest_file, providers
from cyberaudit.reporting.imported import render

HEADER = "ID,Category,Name,Severity,Result,Recommended,TestResult,SeverityFinding,DefaultValue,Filter,Baseline,Timestamp,Recommendation\n"
ROW = '01,Réseau,Firewall,High,"<script>,ws-demo",1,Failed,High,0,,Synthetic,2025-01-01,Review\n'
CSV = HEADER + ROW
runner = CliRunner()


def parse(data, encoding="auto", policy=None):
    return providers["hardeningkitty"].parse(data, encoding, policy, True)


@pytest.mark.parametrize("codec", ["utf-8", "utf-8-sig", "utf-16", "cp1252"])
def test_synthetic_roundtrip(codec):
    data = CSV.encode(codec)
    audit = parse(data, codec if codec == "cp1252" else "auto")
    assert audit.source.sha256 == hashlib.sha256(data).hexdigest()
    (row,) = audit.findings
    assert (
        row.control,
        row.category,
        row.status,
        row.expected,
        row.original_status,
    ) == ("01", "Réseau", "fail", "1", "Failed")
    assert row.original["DefaultValue"] == "0" and row.observed == "<script>,ws-demo"
    assert row.review == "win-firewall" and row.baseline == "Synthetic"
    assert row.collected == "2025-01-01" and row.recommendation == "Review"


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"\xff",
        b"\0",
        HEADER.encode(),
        b"id,name,result,ID,severity\n1,a,b,c,d",
        b"id,name\n1,a",
        (HEADER + "1,a").encode(),
        (HEADER + '"oops').encode(),
        (HEADER + "," * 12).encode(),
        CSV.replace("Firewall", "x" * 8193).encode(),
    ],
)
def test_invalid(body):
    with pytest.raises(ValueError):
        parse(body)


@pytest.mark.parametrize(
    ("label", "status"),
    [
        ("", "unknown"),
        ("Odd", "unknown"),
        ("Passed", "pass"),
        ("Échec", "fail"),
        ("N/A", "na"),
        ("Error", "error"),
    ],
)
def test_status(label, status):
    (row,) = parse(("ID;Name;Result;TestResult\n;a;0;" + label).encode()).findings
    assert row.status == status and row.observed == "0" and row.original_status == label


@pytest.mark.parametrize(
    "result,default,status",
    [
        ("", "True", "unknown"),
        ("  ", "False", "unknown"),
        ("-NODATA-", "False", "unknown"),
        ("0", "True", "review"),
        ("0", "False", "fail"),
    ],
)
def test_evidence_basis(result, default, status):
    raw = f"ID,Name,Result,TestResult,Severity,DefaultValue\n1,Sample,{result},Failed,High,{default}\n".encode()
    (row,) = parse(raw).findings
    assert row.status == status and row.priority == (status == "fail")
    assert row.original_status == "Failed" and row.original["Result"] == result
    (masked,) = parse(raw, policy=Policy()).findings
    assert masked.status == status and masked.original_status == MASK


def test_legacy_and_localized_warning():
    from cyberaudit.integrations.hardeningkitty import normalize

    provider = providers["hardeningkitty"]
    data = b"ID,Name,Result,TestResult,Severity,DefaultValue\n1,A,,Failed,High,True\n2,B,1,Passed,Low,True\n"
    audit = parse(data)
    old = audit.model_copy(
        update={
            "adapter_version": "1.0",
            "findings": tuple(
                normalize(r.original, r.record, legacy=True) for r in audit.findings
            ),
        }
    )
    assert provider.for_report(old).findings == audit.findings
    assert old.findings[0].status == "fail"
    assert [r.status for r in audit.findings] == ["unknown", "review"]
    html = render(audit, "fr")["audit.html"].decode()
    assert "Collection language warning" not in html
    files = render(audit.model_copy(update={"language_warning": True}), "en")
    for lang, warning, missing in [
        ("en", "Collection language warning", "No observed value"),
        ("fr", "Avertissement de langue", "Aucune valeur observée"),
    ]:
        text = PdfReader(io.BytesIO(files[lang + ".pdf"])).pages[0].extract_text()
        for content in (text, files["audit.html"].decode()):
            assert warning in content and missing in content and "Failed" in content


def test_legacy_redacted_does_not_assert_direct_observation():
    provider = providers["hardeningkitty"]
    old = parse(CSV.encode(), policy=Policy()).model_copy(
        update={"adapter_version": "1.0"}
    )
    (row,) = provider.for_report(old).findings
    assert row.status == "review" and not row.priority
    assert old.findings[0].status == "fail"


def test_reject_unsupported_masked_failure():
    data = b"ID,Name,Result,TestResult,Severity,DefaultValue\n1,A,,Failed,High,True\n"
    audit = parse(data, policy=Policy())
    forged = audit.findings[0].model_copy(update={"status": "fail"})
    with pytest.raises(ValueError, match="Unsupported verdict"):
        providers["hardeningkitty"].validate(
            audit.model_copy(update={"findings": (forged,)})
        )


def test_duplicates_before_masking():
    data = (CSV + ROW + ROW.replace("Failed", "Passed")).encode()
    a, b, c = parse(data, policy=Policy()).findings
    assert (
        a.review and c.review and not c.duplicate_of and b.duplicate_of == a.finding_id
    )
    assert a.observed == MASK and a.original == {}
    targeted = parse(data, policy=Policy(mode="targeted")).findings[0]
    assert targeted.observed == MASK and targeted.control == "01"


@pytest.mark.parametrize("policy", [None, Policy(), Policy(mode="targeted")])
def test_saved_validation(policy):
    provider = providers["hardeningkitty"]
    audit = parse((CSV + ROW).encode(), policy=policy)
    provider.validate(audit)
    a, b = audit.findings
    assert a.priority
    for changes in (
        {"adapter_version": "unknown"},
        {"findings": (a, a)},
        {"findings": (a, b.model_copy(update={"observed": "different"}))},
    ):
        with pytest.raises(ValueError):
            provider.validate(audit.model_copy(update=changes))
    bad = {"original": {"key": "secret"}} if policy else {"status": "pass"}
    with pytest.raises(ValueError):
        provider.validate(
            audit.model_copy(update={"findings": (a.model_copy(update=bad),)})
        )


def test_long_and_missing():
    data = "id,name,result,severity\n\n1,Test," + "w" * 8100 + ",Passed\n2,name,,High\n"
    audit = parse(data.encode())
    assert [r.status for r in audit.findings] == ["pass", "unknown"]
    result = render(audit, "en")
    assert len(PdfReader(io.BytesIO(result["fr.pdf"])).pages) > 1
    assert b"Unavailable" in result["audit.html"]
    with pytest.raises(ValueError):
        parse(data.encode(), "utf7")


def test_limits(tmp_path):
    from cyberaudit.integrations.cli import read

    path = tmp_path / "synthetic.csv"
    path.write_bytes(b"1234")
    for ext, limit in [(".json", 10), (".csv", 3)]:
        with pytest.raises(ValueError):
            read(path, ext, limit)


def test_offline_dispatch(tmp_path, monkeypatch):
    path = tmp_path / "synthetic.CSV"
    path.write_bytes(CSV.encode())
    audit = ingest_file("hardeningkitty", path, simulated=True)
    assert (
        audit.simulated
        and audit.source.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    )
    with pytest.raises(ValueError, match="unsupported format"):
        ingest_file("hardeningkitty", path.with_suffix(".exe"))
    monkeypatch.setattr(providers["hardeningkitty"], "parse", lambda *_: audit)
    with pytest.raises(ValueError, match="provenance"):
        ingest_file("hardeningkitty", path)


def test_cli(tmp_path):
    def run(*args):
        return runner.invoke(app, ["integrations", *map(str, args)])

    assert "hardeningkitty" in run("list").output
    path = tmp_path / "synthetic.csv"
    dest = tmp_path / "saved.json"
    path.write_bytes(CSV.encode())
    args = ["--input", path, "--output", dest, "--simulated", "--language-warning"]
    assert run("import", "--provider", "missing", *args).exit_code
    assert run("import", "--provider", "hardeningkitty", *args).exit_code == 0
    assert path.read_bytes() == CSV.encode()
    assert json.loads(dest.read_bytes())["language_warning"] is True
    assert run("import", "--provider", "hardeningkitty", *args).exit_code
    folder = tmp_path / "reports"
    args = ["report", "--input", dest, "--output-dir", folder]
    assert run(*args, "--sha256", "bad").exit_code
    assert run(*args).exit_code == 0
    html = (folder / "audit.html").read_text(encoding="utf8")
    assert (
        "&lt;script&gt;" in html
        and "<script>" not in html
        and html.count("data:application/pdf") == 2
    )
    for lang, title in [("fr", "Contrôles importés"), ("en", "Imported checks")]:
        page = PdfReader(io.BytesIO((folder / f"{lang}.pdf").read_bytes())).pages[0]
        assert title in page.extract_text() and "Réseau" in page.extract_text()
    verify = [
        "evidence",
        "verify",
        "--manifest",
        str(tmp_path / "reports-manifest.json"),
    ]
    assert runner.invoke(app, verify).exit_code == 0
    dest.write_bytes(b"{}")
    assert runner.invoke(app, verify).exit_code
    assert (
        run(
            "import",
            "--provider",
            "hardeningkitty",
            "--input",
            path,
            "--output",
            tmp_path / "redacted.json",
            "--redact",
        ).exit_code
        == 0
    )
    assert "ws-demo" not in json.dumps(
        json.loads((tmp_path / "redacted.json").read_bytes())
    )
