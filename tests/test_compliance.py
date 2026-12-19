"""Synthetic data only. No PowerShell, live audit or private PDFs required."""

import hashlib
import json
from collections import Counter
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cyberaudit.cli import app
from cyberaudit.compliance import Catalog, Report, load_catalog, map_results, verify
from cyberaudit.models import Status

runner = CliRunner()


def sample():
    """Return an explicitly simulated export covering all Windows topics."""
    stamp = "2026-01-01T12:00:00Z"
    checks = dict.fromkeys(m.check_id for m in load_catalog().mappings)
    native = [
        dict(
            check_id=k,
            status=list(Status)[i % len(Status)].value,
            expected="synthetic",
            observed="private test value",
            collected_at=stamp,
        )
        for i, k in enumerate(checks)
    ]
    return dict(
        scope="runtime_and_native",
        session=dict(
            id="00000000-0000-4000-8000-000000000001",
            started_at=stamp,
            simulated=True,
            environment=dict(
                system="Windows", release="test", architecture="test", python="test"
            ),
        ),
        runtime=[
            dict(check_id=k, status="PASS") for k in ("platform", "python-version")
        ],
        native=native,
        summary=dict(Counter(x["status"] for x in native)),
    )


def test_catalog():
    kb = load_catalog()
    assert len(kb.controls) == 9 and len(kb.mappings) == 11
    assert len({m.check_id for m in kb.mappings}) == 10
    assert [(c.reference, c.first_page, c.last_page) for c in kb.controls] == [
        ("5.17", 16, 19),
        ("5.18", 19, 20),
        ("8.2", 63, 64),
        ("8.5", 67, 68),
        ("8.7", 69, 72),
        ("8.8", 72, 74),
        ("8.9", 74, 74),
        ("8.20", 86, 87),
        ("8.24", 89, 90),
    ]
    assert all(not r.verified for r in (*kb.controls, *kb.mappings))
    assert not any(s.verified for s in verify(kb, None).values())


@pytest.mark.parametrize(
    "group,change",
    [
        ("controls", {"last_page": 1}),
        ("controls", {"reference": "5.18"}),
        ("controls", {"verified": True}),
        ("mappings", {"reference": "8.99"}),
        ("mappings", {"id": "M02"}),
        ("mappings", {"check_id": "unknown"}),
        ("mappings", {"check_id": "win-firewall", "reference": "8.20"}),
        ("mappings", {"verified": True}),
        ("mappings", {"limitations": " "}),
    ],
)
def test_invalid_catalog(group, change):
    obj = load_catalog().model_dump(mode="json")
    obj[group][0].update(change)
    with pytest.raises(ValueError):
        Catalog.model_validate(obj)


def test_statuses():
    data = sample()
    kb = load_catalog()
    report = map_results(data, kb, verify(kb, None))
    statuses = {x["check_id"]: x["status"] for x in data["native"]}
    assert len(report.results) == 11
    assert sum(x.check_id == "win-local-admins" for x in report.results) == 2
    assert set(statuses.values()) == set(Status)
    for row in report.results:
        assert row.recorded and row.technical_status == statuses[row.check_id]
        assert row.control_assessment == "MANUAL_REVIEW"
    assert "private test value" not in report.model_dump_json()
    assert "score" not in report.model_dump_json()


def test_missing():
    data = sample()
    data["native"] = []
    data["summary"] = {}
    kb = load_catalog()
    assert all(
        not r.recorded
        and r.technical_status == Status.NOT_ASSESSED
        and r.collected_at is None
        for r in map_results(data, kb, verify(kb, None)).results
    )


@pytest.mark.parametrize(
    "case", ["os", "duplicate", "unknown", "stamp", "session", "summary", "scope"]
)
def test_bad_export(case):
    data = sample()
    match case:
        case "os":
            data["session"]["environment"]["system"] = "Linux"
        case "duplicate":
            data["native"].append(data["native"][0])
        case "unknown":
            data["native"][0]["check_id"] = "bad"
        case "stamp":
            del data["native"][0]["collected_at"]
        case "session":
            del data["session"]["id"]
        case "summary":
            data["summary"] = {}
        case "scope":
            del data["scope"]
    kb = load_catalog()
    with pytest.raises(ValueError):
        map_results(data, kb, verify(kb, None))


def test_owner_decisions(tmp_path):
    kb = load_catalog()
    pdf = tmp_path / "ancs" / "ANCS_Referentiel_Audit_v3.1.pdf"
    pdf.parent.mkdir()
    pdf.write_bytes(b"synthetic")
    kb = kb.model_copy(
        update={
            "source": kb.source.model_copy(
                update={"sha256": hashlib.sha256(pdf.read_bytes()).hexdigest()}
            )
        }
    )
    path = tmp_path / "review" / "decisions.json"
    path.parent.mkdir()

    def save():
        path.write_text(
            json.dumps({"implementation_approved": ["M01"], "verification": decisions})
        )
        return verify(kb, tmp_path)

    revisions = verify(kb, tmp_path)

    def approve(key):
        return dict(
            decision="approve",
            revision=revisions[key].revision,
            note="private",
            decided_at="2026-01-01T00:00:00Z",
        )

    decisions = {}
    assert not save()["M01"].verified
    decisions["M01"] = approve("M01")
    assert not save()["M01"].verified
    decisions["8.7"] = approve("8.7")
    states = save()
    assert states["M01"].verified and states["8.7"].verified
    assert (
        map_results(sample(), kb, states).results[0].control_assessment
        == "MANUAL_REVIEW"
    )
    decisions["8.7"]["decision"] = "revoke"
    assert not save()["M01"].verified
    decisions["8.7"] = approve("8.7")
    decisions["M01"]["revision"] = "0" * 64
    assert not save()["M01"].verified
    decisions["M01"] = approve("M01")
    pdf.write_bytes(b"changed")
    assert not save()["M01"].verified
    decisions["unknown"] = approve("8.7")
    with pytest.raises(ValueError):
        save()
    assert (
        runner.invoke(app, ["compliance", "list", "--sources", str(tmp_path)]).exit_code
        != 0
    )


def test_cli():
    with runner.isolated_filesystem():
        result = runner.invoke(app, ["compliance", "list"])
        assert "Controls: 0 verified, 9 draft" in result.output
        args = ["compliance", "map", "--input", "audit.json"]
        assert runner.invoke(app, args).exit_code != 0
        path = Path("audit.json")
        for raw in ('{"a":1,"a":2}', "x" * 2000001, "private test value"):
            path.write_text(raw)
            result = runner.invoke(app, args)
            assert result.exit_code != 0 and "private test value" not in result.output
        path.write_text(json.dumps(sample()))
        assert runner.invoke(app, args).exit_code == 0
        assert runner.invoke(app, args + ["--output", "../escape.json"]).exit_code != 0
        args += ["--output", "review.json"]
        result = runner.invoke(app, args)
        assert result.exit_code == 0 and "SIMULATED" in result.output
        raw = Path("review.json").read_bytes()
        assert Report.model_validate_json(raw).simulated
        assert runner.invoke(app, args).exit_code != 0
        assert Path("review.json").read_bytes() == raw
