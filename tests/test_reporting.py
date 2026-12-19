"""Offline reporting with simulated records and real embedded PDF parsing."""

import base64
import json
import re
import runpy
from io import BytesIO
from pathlib import Path

import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.compliance import load_catalog, map_results, verify
from cyberaudit.models import Status
from cyberaudit.reporting import html, pdf
from cyberaudit.reporting.models import snapshot
from cyberaudit.reporting.translations import advice, messages


def save(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture
def inputs(tmp_path):
    mod = runpy.run_path(
        str(Path(__file__).resolve().parents[1] / "examples" / "build_samples.py")
    )
    data = mod["sample_data"]()
    kb = load_catalog()
    native = tmp_path / "native.json"
    mapping = tmp_path / "mapping.json"
    save(native, data)
    save(mapping, map_results(data, kb, verify(kb, None)).model_dump(mode="json"))
    return mapping, native


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def pages(body):
    doc = PdfReader(BytesIO(body))
    assert all(
        round(page.mediabox.width) == 595 and round(page.mediabox.height) == 842
        for page in doc.pages
    )
    return [p.extract_text() for p in doc.pages]


def test_consistency(inputs):
    data = snapshot(*inputs)
    assert len(data.references) == 11 and len(data.checks) == 10 and data.controls == 9
    assert data.mapped == 10 and data.findings == 2 and data.missing == 0
    assert data.counts[Status.MANUAL_REVIEW] == 2
    assert sum(sum(x.values()) for x in data.categories.values()) == 10
    assert data.environment == "Windows 11 / x64"
    assert data.confirmed == data.verified == 0
    assert messages("en").keys() == messages("fr").keys()
    with pytest.raises(ValueError):
        messages("../en")


def test_missing_and_recorded_verification(inputs):
    path, _ = inputs
    data = load(path)
    data["results"][0].update(
        recorded=False, technical_status="NOT_ASSESSED", collected_at=None
    )
    for key in ("M02", "8.20"):
        data["verification"][key]["verified"] = True
    save(path, data)
    r = snapshot(path)
    assert r.confirmed == r.verified == 1 and r.mapped == 9 and r.missing == 10
    assert r.checks[0].observed is None
    assert r.environment == "Windows" and r.assessment.startswith("2026-05-12")
    assert (
        r.references[1].verified
        and r.references[2].source_verified
        and not r.references[2].verified
    )
    text = "\n".join(pages(pdf.render(r, "en")))
    assert "Not supplied" in text and "MANUAL_REVIEW" in text
    assert "Verified" in text and "Draft" in text


@pytest.mark.parametrize(
    "case",
    [
        "catalog",
        "missing",
        "repeated",
        "approval",
        "bool",
        "iso",
        "manual",
        "check",
        "date",
        "nonutc",
        "conflict",
        "twin",
        "parent",
    ],
)
def test_invalid_mapping(inputs, case):
    path, native = inputs
    data = load(path)
    row = data["results"][0]
    match case:
        case "catalog":
            data["catalog"]["controls"][0]["last_page"] = 21
        case "missing":
            data["results"].pop()
        case "repeated":
            data["results"].append(row)
        case "approval":
            data["verification"]["M01"]["verified"] = True
        case "bool":
            data["simulated"] = "false"
        case "iso":
            data["independent_iso"] = "approved"
        case "manual":
            row["control_assessment"] = "PASS"
        case "check":
            row["check_id"] = "win-firewall"
        case "date":
            row["collected_at"] = None
        case "nonutc":
            row["collected_at"] = "2026-05-12T08:00:00"
        case "conflict":
            data["results"][7]["technical_status"] = "ERROR"
        case "twin":
            data["verification"]["M02"]["verified"] = "true"
        case "parent":
            del data["verification"]["8.7"]
    save(path, data)
    with pytest.raises(ValueError):
        snapshot(path)


@pytest.mark.parametrize("case", ["session", "simulation", "time", "host"])
def test_mismatched_evidence(inputs, case):
    _, native = inputs
    data = load(native)
    match case:
        case "session":
            data["session"]["id"] = "20000000-0000-4000-8000-000000000001"
        case "simulation":
            data["session"]["simulated"] = False
        case "time":
            data["native"][0]["collected_at"] = "2026-01-01T00:00:00Z"
        case "host":
            data["session"]["environment"]["release"] = "a" * 99
    save(native, data)
    with pytest.raises(ValueError):
        snapshot(*inputs)


@pytest.mark.parametrize("lang", ["fr", "en"])
def test_languages(inputs, lang):
    path, native = inputs
    data = load(path)
    data["results"][0]["technical_status"] = "NOT_APPLICABLE"
    data["results"][1]["technical_status"] = "ERROR"
    save(path, data)
    r = snapshot(path)
    assert set(r.counts) == set(Status)
    t = messages(lang)
    pdfs = {k: pdf.render(r, k) for k in ("fr", "en")}
    page = html.render(r, lang, pdfs).decode()
    assert page.startswith("<!doctype html>") and f'<html lang="{lang}">' in page
    # Public citations are user-activated links, never remotely loaded assets.
    from cyberaudit.reporting.models import ANCS_URL

    offline = re.sub(
        r'<a class="source" href="'
        + re.escape(ANCS_URL)
        + r'(?:#page=\d+)?" target="_blank" rel="noopener noreferrer"',
        "",
        page,
    )
    assert "https://" not in offline and "http://" not in offline
    assert page.count('data-id="win-local-admins"') == 2
    text = " ".join(" ".join(pages(pdfs[lang])).split())
    for label in (
        "findings",
        "pending",
        "overview",
        "scope",
        "method",
        "results",
        "details",
        "evidence",
        "refs",
        "recommend",
        "manual",
        "limits",
        "conclusion",
        "sim",
    ):
        assert t[label] in page and t[label] in text
    for c in r.checks:
        assert c.status.value in text and c.id in text and t[c.status] in page
        assert advice(c, t) in page
    assert t["notice"] in text
    assert "MANUAL_REVIEW" in text
    for link in r.references:
        assert link.pages in page and link.pages in text
    assert r.session in page and r.session in text


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_priority_and_sources(inputs, lang):
    from cyberaudit.reporting.models import ANCS_URL

    r = snapshot(*inputs)
    body = pdf.render(r, lang)
    links = [
        str(item.get_object()["/A"]["/URI"])
        for p in PdfReader(BytesIO(body)).pages
        for item in p.get("/Annots", [])
    ]
    assert links == [ANCS_URL] + [ref.url for ref in r.references]
    assert r.references[0].url == ANCS_URL + "#page=69"
    page = html.render(r, lang, {"en": body, "fr": body}).decode()
    assert messages(lang)["priority"] in page
    assert (
        re.findall('data-check="([^"]+)"', page)
        == ["win-password-policy", "win-lockout-policy"] * 2
    )
    for ref in r.references:
        assert f'href="{ref.url}"' in page


def test_priority_deduplicates_and_handles_empty(inputs):
    path, _ = inputs
    data = load(path)
    for row in data["results"]:
        row["technical_status"] = "PASS"
    save(path, data)
    review = snapshot(path)
    assert not review.priority and review.findings == 0
    assert (
        messages("en")["nonePriority"]
        in html.render(review, "en", {"fr": b"", "en": b""}).decode()
    )
    for row in data["results"]:
        if row["check_id"] == "win-local-admins":
            row["technical_status"] = "PARTIAL"
    save(path, data)
    assert len(snapshot(path).priority) == 1


def test_untrusted_and_long(inputs):
    path, native = inputs
    data = load(native)
    payload = '</script><img src=x onerror="alert(1)"> & <b>épreuve</b>'
    data["native"][0]["observed"] = payload + "\n" + "M" * 18000 + "ENDTEXT"
    save(native, data)
    r = snapshot(path, native)
    body = pdf.render(r, "fr")
    content = pages(body)
    assert len(content) > 8 and all("Page  /" in p or "Page /" in p for p in content)
    assert "ENDTEXT" in "".join("".join(content).split())
    page = html.render(r, "fr", {"fr": body, "en": pdf.render(r, "en")}).decode()
    assert "<img" not in page and "&lt;/script&gt;" in page
    assert page.count("<script nonce=") == page.count("</script>") == 1
    nonce = re.search(r'<script nonce="([^"]+)"', page).group(1)
    assert f"script-src 'nonce-{nonce}'" in page
    assert "épreuve" in page and "épreuve" in "".join(content)
    assert load(native) == data


def run(path, *args):
    return CliRunner().invoke(app, ["report", "--input", str(path), *map(str, args)])


@pytest.mark.parametrize("lang", ["fr", "en"])
@pytest.mark.parametrize("fmt", ["pdf", "html"])
def test_cli_single(inputs, lang, fmt):
    path, native = inputs
    file = path.with_suffix("." + fmt)
    args = ["--lang", lang, "--format", fmt, "--output", file]
    assert run(path, *args).exit_code == 0
    body = file.read_bytes()
    assert body.startswith(b"%PDF" if fmt == "pdf" else b"<!doctype")
    assert run(path, *args).exit_code != 0 and file.read_bytes() == body


def test_all(inputs):
    path, native = inputs
    folder = path.parent / "export"
    args = ["--audit-input", native, "--format", "all", "--output-dir", folder]
    assert run(path, *args).exit_code == 0
    assert len(list(folder.iterdir())) == 3
    text = (folder / "audit-fr.html").read_text(encoding="utf-8")
    matches = re.findall(
        r'download="(audit-..\.pdf)" href="data:application/pdf;base64,([^"]+)"', text
    )
    assert len(matches) == 2
    for name, encoded in matches:
        raw = (folder / name).read_bytes()
        assert base64.b64decode(encoded) == raw
        assert "10 characters" in "".join(pages(raw))
    assert run(path, *args).exit_code != 0


@pytest.mark.parametrize(
    "args",
    [
        ["--format", "xml"],
        ["--format", "html", "--lang", "it"],
        ["--format", "pdf", "--output", "a.html"],
        ["--format", "all", "--output", "f.html"],
        ["--format", "html", "--output", "../escape.html"],
    ],
)
def test_errors(inputs, args):
    assert run(inputs[0], *args).exit_code != 0


def test_json_errors(inputs):
    path, native = inputs
    args = ["--format", "html", "--output", path.with_suffix(".html")]
    for raw in ('{"secret":"private-test", "secret":1}', "invalid private-test"):
        path.write_text(raw)
        result = run(path, *args)
        assert result.exit_code != 0 and "private-test" not in result.output
        assert not args[-1].exists()


def test_blocked_output(inputs):
    path, _ = inputs
    root = path.parent / "file"
    root.write_text("x")
    assert run(path, "--format", "pdf", "--output", root / "blocked.pdf").exit_code != 0
