"""Use a substitute fingerprint. No licensed files or real decisions required."""

import hashlib
from io import BytesIO

import pytest
from pypdf import PdfReader

from cyberaudit.evidence.redaction import Policy
from cyberaudit.unified import annex
from cyberaudit.unified.assemble import assemble, sanitize
from cyberaudit.unified.frameworks import inventory, map_session
from cyberaudit.unified.presentation import View, render


@pytest.fixture
def mapped(session, tmp_path, monkeypatch):
    pdf = tmp_path / "iso/ISO27001-2022.pdf"
    pdf.parent.mkdir()
    pdf.write_bytes(b"private substitute")
    monkeypatch.setattr(annex, "SOURCE", hashlib.sha256(pdf.read_bytes()).hexdigest())
    rules, states = inventory(tmp_path)
    assert not any(
        states[k].verified for k in states if k.startswith(("ISO", "A.", "HK"))
    )
    pdf.write_bytes(b"changed")
    assert "ISO001" not in inventory(tmp_path)[1]
    return map_session(assemble(*session)[0], rules), rules


def test_reviewed_references(mapped):
    bundle, rules = mapped
    view = View(bundle, "en")
    iso = [v for v in view.links.values() if v.framework == "ISO"]
    assert len(iso) == 15
    assert len(view.links) == 31
    assert {x.ref: x.pages for x in iso} == {
        "A.8.2": "17",
        "A.8.5": "17",
        "A.8.7": "17",
        "A.8.8": "17",
        "A.8.9": "18",
        "A.8.15": "18",
        "A.8.20": "19",
        "A.8.24": "19",
    }
    assert all(x.conclusion == "MANUAL_REVIEW" and x.summary and x.french for x in iso)
    assert "Distinct controls 8" in view.frameworks["ISO"]
    assert "Mappings 16" in view.frameworks["ANCS"]
    assert {link.id for link in bundle.rows[10].links} == {
        "HK01",
        "HK04",
        "ISO011",
        "ISO014",
    }
    for key, value in [("version", "9.9.9"), ("expected", "0")]:
        row = bundle.rows[10].model_copy(update={key: value})
        assert not any(rule.matches(bundle, row) for rule in rules)
    changed = bundle.model_copy(update={"baseline": "f" * 64})
    assert not any(rule.matches(changed, bundle.rows[10]) for rule in rules)
    native = bundle.rows[0].model_copy(update={"version": "9.9.9"})
    assert not any(
        r.matches(bundle, native) for r in rules if r.link.framework == "ISO"
    )


@pytest.mark.parametrize(
    "lang,phrase",
    [("en", "Check Defender protection"), ("fr", "Examiner la protection Defender")],
)
def test_bilingual_annex(mapped, lang, phrase):
    bundle, _ = mapped
    outputs = render(bundle, lang)
    html = outputs["audit.html"].decode()
    assert phrase in html and f'id="{lang}-ISO015"' in html
    assert "private substitute" not in html
    text = " ".join(
        p.extract_text() for p in PdfReader(BytesIO(outputs[lang + ".pdf"])).pages
    )
    assert phrase in text and "ISO015" in text and "HK05" in text
    assert "certification ISO" in text or "ISO certification" in text
    masked = sanitize(bundle, Policy())
    assert phrase not in masked.model_dump_json()
    assert "ISO001" in masked.model_dump_json()
    assert masked.fingerprints == bundle.fingerprints
