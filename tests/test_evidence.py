"""Offline integrity and redaction regressions. All inputs are synthetic."""

import base64
import hashlib
import json
import re
import runpy
from importlib.metadata import version
from io import BytesIO
from pathlib import Path

import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.compliance import load_catalog, map_results, verify
from cyberaudit.evidence.integrity import Fingerprint, digest, read_manifest
from cyberaudit.evidence.redaction import MASK, Policy, sanitize
from cyberaudit.reporting.models import snapshot
from cyberaudit.reporting.translations import advice, messages


def run(*args, code=0):
    result = CliRunner().invoke(app, list(map(str, args)))
    assert result.exit_code == code, (result.output, result.exception)
    return result.output


def cmd(*args, code=0):
    return run("evidence", *args, code=code)


def write(path, obj):
    path.write_bytes(json.dumps(obj, ensure_ascii=False).encode())


def read(path):
    return json.loads(path.read_bytes())


SECRETS = [
    "PRIVATE-PC99",
    "DOMAIN\\test.person",
    "somebody@example.invalid",
    "192.0.2.115",
    "2001:db8::dafe",
    "C:\\Users\\Example\\Confidential",
    "/home/secret-user/private",
    "never-publish-this",
    "token-value-123",
    "PrivateAlias",
]


@pytest.fixture
def case(tmp_path):
    data = runpy.run_path(
        str(Path(__file__).resolve().parents[1] / "examples" / "build_samples.py")
    )["sample_data"]()
    audit = tmp_path / "audit.json"
    mapping = tmp_path / "mapping.json"
    kb = load_catalog()
    data["session"]["environment"]["release"] = "11"
    data["session"]["environment"]["architecture"] = "host=PRIVATE-PC99"
    data["native"][0]["observed"] = "email=" + SECRETS[2]
    data["native"][0]["expected"] = "token=" + SECRETS[8]
    for i, secret in enumerate(SECRETS):
        data["native"][i]["observed"] = [
            "Computer name: ",
            "",
            "",
            "",
            "",
            "",
            "",
            "pwd=",
            "Authorization: Bearer ",
            "",
        ][i] + secret
    write(audit, data)
    write(mapping, map_results(data, kb, verify(kb, None)).model_dump(mode="json"))
    return audit, mapping, tmp_path / "manifest.json"


def extract(raw):
    return "\n".join(p.extract_text() for p in PdfReader(BytesIO(raw)).pages)


def test_fingerprint(tmp_path):
    path = tmp_path / "original.json"
    body = b"\xef\xbb\xbf{\r\n}\r\n" + b" " * 1_050_000
    path.write_bytes(body)
    assert digest(path) == Fingerprint.of(body)
    assert hashlib.sha256(body).hexdigest() in cmd("hash", "--input", path)
    assert path.read_bytes() == body


def baseline(case):
    audit, mapping, manifest = case
    cmd("hash", "--input", audit, "--input", mapping, "--manifest", manifest)
    return manifest


def test_manifest(case):
    audit, mapping, manifest = case
    m = read_manifest(baseline(case))
    assert str(m.session_id) == read(mapping)["session_id"]
    assert m.created_at.utcoffset().total_seconds() == 0
    assert m.app_version == version("cyberaudit-tn")
    assert {x.evidence_type for x in m.files} == {"mapping", "audit"}
    assert all(
        x.sha256 == hashlib.sha256((audit.parent / x.filename).read_bytes()).hexdigest()
        for x in m.files
    )
    assert "OK  audit.json" in cmd("verify", "--manifest", manifest)
    before = manifest.read_bytes()
    cmd("hash", "--input", mapping, "--manifest", manifest, code=2)
    assert manifest.read_bytes() == before
    audit.write_bytes(b"!" + audit.read_bytes()[1:])
    mapping.unlink()
    text = cmd("verify", "--manifest", manifest, code=1)
    assert "MODIFIED  audit.json" in text and "MISSING  mapping.json" in text


@pytest.mark.parametrize(
    "bad",
    [
        "../escape.json",
        "/absolute.json",
        r"C:\bad.json",
        r"\\other\file.json",
        "report.pdf",
        "folder//a.json",
        "NUL.json",
        "foo:stream.json",
        "manifest.json",
    ],
)
def test_manifest_paths(case, bad):
    file = baseline(case)
    obj = read(file)
    obj["files"][0]["filename"] = bad
    write(file, obj)
    cmd("verify", "--manifest", file, code=2)


@pytest.mark.parametrize(
    "bad", ["size", "digest", "duplicate", "timestamp", "invalid", "duplicate_keys"]
)
def test_corrupt(case, bad):
    file = baseline(case)
    obj = read(file)
    match bad:
        case "size":
            obj["files"][0]["size"] = -1
        case "digest":
            obj["files"][0]["sha256"] = "?"
        case "timestamp":
            obj["created_at"] = "2026-01-01T00:00:00+03:00"
        case "duplicate":
            obj["files"].append(obj["files"][0])
    write(file, obj)
    if bad == "invalid":
        file.write_bytes(b"\x00")
    if bad == "duplicate_keys":
        file.write_text('{"a":1,"a":2}')
    cmd("verify", "--manifest", file, code=2)


@pytest.mark.parametrize(
    "value",
    [
        "host: Workstation22",
        "ComputerName = Branch8",
        "USER_NAME=example",
        "example@example.invalid",
        "192.0.2.1:22",
        "[2001:db8::2]:443",
        "::1",
        "DOMAIN\\Alice",
        r"C:\Users\Name\Work file.txt",
        "/var/private/one",
        "password='two words'",
        "api-key: Example",
        "bearer SomeTest",
        "refresh_token=Sample",
        "-----BEGIN PRIVATE KEY-----\ndemo",
        "customA",
        "laptop-foo",
        "alice.corp",
        "nom d’utilisateur: essai",
    ],
)
def test_targeted(value):
    assert Policy(mode="targeted", literals=("CUSTOMa",)).clean(value) == MASK


def test_clean():
    assert Policy().clean("bare-identifier") == MASK
    assert (
        Policy(mode="targeted").clean("Threshold: 5 attempts")
        == "Threshold: 5 attempts"
    )
    assert Policy(mode="targeted").clean("Release 3.11.2") == "Release 3.11.2"


@pytest.mark.parametrize("mode", ["strict", "targeted"])
def test_consistency(case, mode):
    audit, mapping, manifest = case
    original = audit.read_bytes(), mapping.read_bytes()
    config = audit.parent / "policy.json"
    write(config, dict(mode=mode, literals=["privatealias"]))
    clean = audit.with_name("clean.json")
    cmd("redact", "--input", audit, "--output", clean, "--config", config)
    assert all(s not in clean.read_text() for s in SECRETS)
    assert all(row["observed"] == MASK for row in read(clean)["native"])
    assert read(clean)["summary"] == read(audit)["summary"]
    sanitized = snapshot(mapping, clean)
    full = snapshot(mapping, audit)
    assert sanitized.counts == full.counts and sanitized.references == full.references
    folder = audit.parent / "out"
    trusted = baseline(case)
    final = audit.parent / "full.json"
    run(
        "report",
        "--input",
        mapping,
        "--audit-input",
        audit,
        "--redact",
        "--config",
        config,
        "--format",
        "all",
        "--output-dir",
        folder,
        "--manifest",
        final,
        "--trusted-manifest",
        trusted,
    )
    page = (folder / "audit-fr.html").read_text(encoding="utf-8")
    assert all(v not in page for v in SECRETS)
    for fp in (audit, mapping):
        assert digest(fp).sha256 in page
    links = re.findall(
        r'download="audit-(en|fr).pdf" href="data:application/pdf;base64,([^"]+)"', page
    )
    assert len(links) == 2
    for lang, b64 in links:
        raw = base64.b64decode(b64)
        assert raw == (folder / f"audit-{lang}.pdf").read_bytes()
        text = " ".join(extract(raw).split())
        assert all(v not in text and v.encode() not in raw for v in SECRETS)
        t = messages(lang)
        for label in ("integrity", "matched", mode):
            assert t[label] in page and t[label] in text
        assert MASK in text and digest(audit).sha256 in text
        assert advice(full.checks[4], t) in page
        assert "MANUAL_REVIEW" in text
    assert len(read_manifest(final).files) == 5
    assert cmd("verify", "--manifest", final).count("OK  ") == 5
    (folder / "audit-fr.pdf").write_bytes(b"corrupt")
    assert "MODIFIED" in cmd("verify", "--manifest", final, code=1)
    assert original == (audit.read_bytes(), mapping.read_bytes())


@pytest.mark.parametrize(
    "release,arch,shown_release,shown_arch",
    [
        ("10", "x86", "10", "x86"),
        ("11", "x64", "11", "AMD64"),
        ("11", "X86_64", "11", "AMD64"),
        ("11", "aarch64", "11", "ARM64"),
        ("11", "ARM64", "11", "ARM64"),
        ("11.0.22631", "AMD64", MASK, "AMD64"),
        ("11-PRIVATE-PC99", "AMD64", "[REDACTED]", "AMD64"),
        ("11", "AMD64\\private-user", "11", MASK),
        ("11", "AMD64\nuser=PrivateAlias", "11", MASK),
        ("192.0.2.115", "win-laptop", MASK, MASK),
        ("１２", "АMD64", MASK, MASK),
    ],
)
def test_strict_metadata_allowlist(case, release, arch, shown_release, shown_arch):
    data = read(case[0])
    env = data["session"]["environment"]
    env.update(
        release=release,
        architecture=arch,
        python="private-version",
        hostname="private-host",
        machine_id="private-id",
        username="private-user",
    )
    data["native"][0].update(expected="AMD64", observed="11")
    result = sanitize(data, Policy())
    assert result.session.environment.model_dump() == dict(
        system="Windows", release=shown_release, architecture=shown_arch, python=MASK
    )
    assert all(x.expected == x.observed == MASK for x in result.native)
    assert env["architecture"] == arch


def test_strict_metadata_across_formats(case):
    audit, mapping, _ = case
    data = read(audit)
    data["session"]["environment"].update(
        architecture="AMD64", python="private-build", machine_id="private-machine"
    )
    write(audit, data)
    original = audit.read_bytes()
    clean = audit.with_name("safe.json")
    cmd("redact", "--input", audit, "--output", clean)
    assert read(clean)["session"]["environment"] == dict(
        system="Windows", release="11", architecture="AMD64", python=MASK
    )
    label = "Windows 11 / AMD64"
    assert snapshot(mapping, clean).environment == label
    out = audit.parent / "bundle"
    run(
        "report",
        "--input",
        mapping,
        "--audit-input",
        audit,
        "--redact",
        "--format",
        "all",
        "--output-dir",
        out,
    )
    page = (out / "audit-fr.html").read_text(encoding="utf-8")
    assert page.count(label) == 2
    downloads = re.findall(
        r'download="audit-(en|fr).pdf" href="data:application/pdf;base64,([^"]+)"', page
    )
    assert {lang for lang, _ in downloads} == {"en", "fr"}
    outputs = [page, clean.read_text(encoding="utf-8")]
    for lang, payload in downloads:
        pdf = base64.b64decode(payload)
        assert pdf == (out / f"audit-{lang}.pdf").read_bytes()
        text = extract(pdf)
        assert label in text and MASK in text
        outputs.append(text)
    for output in outputs:
        assert all(
            secret not in output
            for secret in [*SECRETS, "private-build", "private-machine"]
        )
    assert audit.read_bytes() == original


def test_defaults(case):
    audit, mapping, manifest = case
    for old in (audit, mapping):
        new = old.with_name("clean-" + old.name)
        cmd("redact", "--input", old, "--output", new)
        if old == mapping:
            assert read(old) == read(new)
        else:
            assert read(new)["native"][4]["expected"] == MASK
        cmd("redact", "--input", old, "--output", old, code=2)
    cmd("redact", "--input", audit, "--output", audit.with_suffix(".txt"), code=2)
    run(
        "report",
        "--input",
        mapping,
        "--format",
        "pdf",
        "--output",
        mapping.with_suffix(".pdf"),
        "--manifest",
        manifest,
        "--lang",
        "en",
    )
    assert messages("en")["unchecked"] in " ".join(
        extract(mapping.with_suffix(".pdf").read_bytes()).split()
    )
    assert len(read_manifest(manifest).files) == 2


@pytest.mark.parametrize(
    "problem", ["edited", "session", "config", "file", "root", "partial"]
)
def test_block_before_output(case, problem):
    audit, mapping, manifest = case
    baseline(case)
    out = audit.with_suffix(".html")
    args = ["--trusted-manifest", manifest]
    match problem:
        case "edited":
            audit.write_bytes(audit.read_bytes() + b"\n")
        case "session":
            obj = read(manifest)
            obj["session_id"] = "00000000-0000-4000-8000-000000000099"
            write(manifest, obj)
        case "config":
            args += ["--config", mapping]
        case "file":
            args += ["--manifest", manifest]
        case "root":
            args += ["--manifest", audit.parent / "sub" / "out.json"]
        case "partial":
            obj = read(manifest)
            obj["files"].pop()
            write(manifest, obj)
    run(
        "report",
        "--input",
        mapping,
        "--audit-input",
        audit,
        "--format",
        "html",
        "--output",
        out,
        *args,
        code=2,
    )
    assert not out.exists()


def test_only_reports(case):
    audit, mapping, manifest = case
    report = audit.with_suffix(".pdf")
    report.write_bytes(b"simulated bytes")
    args = ["hash", "--input", report, "--manifest", manifest]
    cmd(*args, code=2)
    cmd(*args, "--session-id", read(mapping)["session_id"])
    assert "OK" in cmd("verify", "--manifest", manifest)


def test_reject_wrong_session_and_unknown_files(case):
    audit, mapping, manifest = case
    doc = read(mapping)
    doc["session_id"] = "00000000-0000-4000-8000-000000000099"
    write(mapping, doc)
    cmd("hash", "--input", audit, "--input", mapping, "--manifest", manifest, code=2)
    file = audit.with_suffix(".txt")
    file.write_text("sample")
    cmd("hash", "--input", file, "--manifest", manifest, code=2)
    cmd("hash", "--input", audit.parent, code=2)
    assert not manifest.exists()


def test_corrupt_policy_and_unknown_runtime(case):
    audit, _, manifest = case
    policy = audit.parent / "rules.json"
    write(policy, {"mode": "typo"})
    args = ["redact", "--input", audit, "--output", manifest]
    cmd(*args, "--config", policy, code=2)
    policy.write_bytes(b" " * 2000001)
    cmd(*args, "--config", policy, code=2)
    cmd(*args, "--config", audit.with_suffix(".txt"), code=2)
    data = read(audit)
    data["runtime"][0]["check_id"] = "sensitive input"
    write(audit, data)
    assert "sensitive input" not in cmd(*args, code=2)
    assert not manifest.exists()


def test_unreadable_artifact(case):
    audit, _, manifest = case
    file = audit.with_suffix(".html")
    file.write_text("test")
    cmd("hash", "--input", audit, "--input", file, "--manifest", manifest)
    file.unlink()
    file.mkdir()
    assert "UNREADABLE" in cmd("verify", "--manifest", manifest, code=1)
