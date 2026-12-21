import csv
import json
from io import BytesIO, StringIO

import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.evidence.redaction import Policy
from cyberaudit.models import Status
from cyberaudit.risk.engine import Decision, Method, Register, Review, identifier
from cyberaudit.unified.assemble import assemble, sanitize
from cyberaudit.unified.frameworks import inventory, map_session
from cyberaudit.unified.presentation import View, render


@pytest.fixture
def bundle(session):
    return map_session(assemble(*session)[0], inventory(None)[0])


@pytest.mark.parametrize(
    "n,label",
    [
        (1, "low"),
        (4, "low"),
        (5, "medium"),
        (9, "medium"),
        (10, "high"),
        (16, "high"),
        (17, "critical"),
        (25, "critical"),
    ],
)
def test_boundaries(n, label):
    assert Method().classify(n) == label


@pytest.mark.parametrize("value", [0, 6, -1, 1.5, "2", True, None])
@pytest.mark.parametrize("key", ["impact", "likelihood"])
def test_dimensions(key, value):
    fields = dict(impact=2, likelihood=2, rationale="test")
    fields[key] = value
    with pytest.raises(ValueError):
        Decision(**fields)


def test_method():
    m = Method(thresholds=(4, 9, 16), hours=(720, 360, 96, 12, 36))
    assert m.classify(16) == "critical"
    assert m.window("critical", "days") == "12–36 h"
    assert m.window("high", "days") == "4 days"
    with pytest.raises(ValueError):
        Method(thresholds=(7, 7, 12))
    with pytest.raises(ValueError):
        m.classify(26)
    with pytest.raises(ValueError):
        Decision(validation="validated")
    with pytest.raises(ValueError):
        Decision(likelihood=1, impact=2)
    with pytest.raises(ValueError):
        Decision(target="2026-02-30")
    with pytest.raises(ValueError):
        Decision(target="20260201")


def scored(b):
    d = {}
    for item, (chance, i) in zip(
        [x for x in Register(b).items if x.validation == "awaiting"],
        [(2, 2), (5, 5), (2, 4)],
        strict=True,
    ):
        d[item.id] = Decision(
            likelihood=chance,
            impact=i,
            rationale="private explanation",
            owner="=privateOwner",
            target="2027-01-14",
            treatment="avoid",
            validation="validated" if chance == 5 else "provisional",
        )
    return Review(session=b.session, decisions=d)


def test_register(bundle):
    original = bundle.model_dump_json()
    reg = Register(bundle)
    assert reg.scored == 0 and reg.states == {"awaiting": 3, "evidence": 7}
    assert all(not i.score and not i.decision.target for i in reg.items)
    assert sum(bool(i.row.conflict) for i in reg.items) == 1
    assert not any(i.row.duplicate_of for i in reg.items)
    row = bundle.rows[10]
    assert len(row.links) == 2
    assert sum(i.id == identifier(row) for i in reg.items) == 1
    review = scored(bundle)
    result = Register(bundle, review)
    assert [i.score for i in result.items[:3]] == [25, 8, 4]
    assert result.states["validated"] == 1 and result.states["provisional"] == 2
    assert result.cells[5, 5] == 1 and sum(result.cells.values()) == 3
    assert bundle.model_dump_json() == original
    with pytest.raises(ValueError):
        Register(bundle, Review(session="other"))
    with pytest.raises(ValueError):
        Register(
            bundle, Review(session=bundle.session, decisions={"bogus": Decision()})
        )
    assert (
        Register(
            bundle, review.model_copy(update={"method": Method(thresholds=(4, 8, 12))})
        ).counts["high"]
        == 1
    )


@pytest.mark.parametrize(
    "change",
    [
        {"observed": ""},
        {"observed": "-NODATA-"},
        {"limitations": ("default",)},
        *(
            {"status": s}
            for s in (
                Status.ERROR,
                Status.MANUAL_REVIEW,
                Status.INSUFFICIENT_PERMISSIONS,
                Status.NOT_ASSESSED,
            )
        ),
    ],
)
def test_missing(bundle, change):
    row = bundle.rows[10].model_copy(update=change)
    b = bundle.model_copy(update={"rows": (*bundle.rows[:10], row, *bundle.rows[11:])})
    for data in (b, sanitize(b, Policy())):
        assert Register(data).states["evidence"] == 8
        with pytest.raises(ValueError):
            Register(data, scored(bundle))


def test_reports(bundle):
    review = scored(bundle)
    outputs = render(bundle, "en", review)
    html = outputs["audit.html"].decode()
    assert html.count('data-cell="') == 50
    assert 'data-xy="5-5"' in html
    for lang, label in [("en", "Risk matrix"), ("fr", "Matrice des risques")]:
        pdf = PdfReader(BytesIO(outputs[lang + ".pdf"]))
        text = " ".join(p.extract_text() for p in pdf.pages)
        assert label in text and label in html
        assert "private explanation" in text and "24–72 h" in text
        assert all(key in text for key in review.decisions)
    masked = sanitize(bundle, Policy())
    safe = render(masked, "fr", review)
    for fmt in ("csv", "json"):
        data = View(masked, "fr", Register(masked, review)).risk.export(masked, fmt)
        assert (
            b"privateOwner" not in data
            and b"private explanation" not in data
            and b"2027-01-14" not in data
        )
    assert b"privateOwner" not in safe["audit.html"]
    for lang in ("en", "fr"):
        assert "private explanation" not in "".join(
            p.extract_text() for p in PdfReader(BytesIO(safe[lang + ".pdf"])).pages
        )
    view = View(bundle, "en", Register(bundle, review)).risk
    rows = list(
        csv.DictReader(StringIO(view.export(bundle, "csv").decode("utf-8-sig")))
    )
    assert rows[0]["owner"] == "'=privateOwner"
    assert rows[0]["target"] == "2027-01-14" and rows[0]["treatment"] == "avoid"
    assert json.loads(view.export(bundle, "json"))["register"][0]["score"] == 25


def test_cli(session, tmp_path, bundle):
    runner = CliRunner()
    scope, pin, native, external = session

    def run(*args):
        return runner.invoke(app, [str(a) for a in args])

    path = tmp_path / "original"
    assert (
        run(
            "unified",
            "build",
            "--scope",
            scope,
            "--trusted-sha256",
            pin,
            "--native",
            native,
            "--csv",
            external,
            "--dataset-only",
            "--output-dir",
            path,
        ).exit_code
        == 0
    )
    decisions = tmp_path / "review.json"
    decisions.write_text(scored(bundle).model_dump_json())
    options = [
        "--manifest",
        tmp_path / "original-manifest.json",
        "--decisions",
        decisions,
    ]
    result = run("risk", "list", *options)
    assert "critical" in result.output and "privateOwner" not in result.output
    for sub in ("assess", "export"):
        dest = tmp_path / sub
        assert (
            run("risk", sub, *options, "--output-dir", dest, "--redact").exit_code == 0
        )
        assert (dest / "audit.html").exists() == (sub == "assess")
        assert (dest / "register.csv").exists()
        assert run("risk", sub, *options, "--output-dir", dest).exit_code != 0
        params = (
            "evidence",
            "verify",
            "--manifest",
            tmp_path / (sub + "-manifest.json"),
        )
        assert run(*params).exit_code == 0
        (dest / "register.json").write_bytes(b"modified")
        assert run(*params).exit_code != 0
    assert (
        run(
            "risk", "export", *options, "--lang", "es", "--output-dir", tmp_path / "bad"
        ).exit_code
        != 0
    )
    decisions.write_text('{"session":"a","session":"b"}')
    assert run("risk", "list", *options).exit_code != 0
    external.write_bytes(b"changed")
    assert run("risk", "list", *options[:2]).exit_code != 0
