"""Simulated CSF profile and decision regression tests."""

import hashlib
import json
import re
from pathlib import Path

import pytest
from pypdf import PdfReader

from cyberaudit.gui.assisted import Factors, review, suggest
from cyberaudit.gui.core import CORE, FUNCTIONS, SOURCE
from cyberaudit.gui.profiles import ROUTES, candidates, supported
from cyberaudit.gui.report_data import package
from cyberaudit.gui.report_view import record
from cyberaudit.gui.server import Backend, Command
from cyberaudit.gui.workflow import Publication
from cyberaudit.risk.engine import Method
from cyberaudit.risk.lifecycle import Lifecycle


def test_core():
    assert len(CORE) == 106
    assert len({k.split("-")[0] for k in CORE}) == 22
    assert {k: sum(ref.startswith(k) for ref in CORE) for k in FUNCTIONS} == dict(
        GV=31, ID=21, PR=22, DE=11, RS=13, RC=8
    )
    for ref, item in CORE.items():
        assert (
            item["source"] == SOURCE + " · A · " + ref and item["status"] == "pending"
        )
        for field in ("topic", "questions", "evidence", "explanation"):
            assert len(item[field]) == 2 and all(item[field])


def test_source():
    path = Path("docs/sources/nist/NIST.CSWP.29.pdf")
    if not path.exists():
        pytest.skip("Private source not installed")
    assert (
        hashlib.sha256(path.read_bytes()).hexdigest()
        == "3c31f46fee98cac0c4323453e5109291a213b4de7fef8c058af9bf67f717433c"
    )
    raw = "".join(p.extract_text() for p in PdfReader(path).pages).replace(" ", "")
    assert "February26,2024" in raw
    assert re.findall(r"([A-Z]{2}\.[A-Z]{2}-\d{2}):", raw) == list(CORE)


def test_approved_references():
    assert len(ROUTES) == 7
    for ref, kind, *notes in ROUTES.values():
        assert (
            ref in CORE
            and kind in ("direct", "supporting", "conditional")
            and len(notes) == 4
            and all(notes)
        )
    a = dict(
        files=[],
        risks=[],
        native="f",
        integrity={"f": "ok"},
        answers={"iso:5.18": dict(final=True, evidence=["f", "f"])},
    )
    assert candidates(a)["iso:5.18/review"] == ["f"]
    a["integrity"]["f"] = "missing"
    assert not candidates(a)


def test_profile_database_and_reports(tmp_path):
    backend = Backend(tmp_path / "workspace", tmp_path)
    a = backend.execute(
        Command(
            op="create",
            data=dict(
                organization="Demo",
                auditor="QA",
                asset="Lab",
                scope="Lab",
                authorized=True,
                simulated=True,
            ),
        )
    )["audit"]
    assert "profiles" not in a

    def update(**kw):
        return backend.execute(
            Command(
                op="profile",
                id=a["id"],
                revision=a["revision"],
                data=dict(
                    ref="ID.AM-01",
                    scope="SecretValue",
                    status="partial",
                    current="Sample",
                    **kw,
                ),
            )
        )

    with pytest.raises(ValueError):
        update(comparison="gap")
    with pytest.raises(ValueError):
        update(links=["file/unknown"])
    a = update(comparison="gap", target="Target", priority="high")["audit"]
    restored = Backend(tmp_path / "workspace", tmp_path).execute(
        Command(op="open", id=a["id"])
    )["audit"]
    assert restored["profiles"] == a["profiles"]
    for lang in ("en", "fr"):
        reports = package(
            restored,
            Publication(sections={"nist"}, formats={"pdf", "json", "csv", "html"}),
            lang,
        )
        assert all(b"SecretValue" not in body for body in reports.values())
        assert b"ID.AM-01" in reports["nist.csv"]
        assert reports["audit-" + lang + ".pdf"].startswith(b"%PDF")
        rows = json.loads(reports["assessment.json"])["nist"]
        assert (
            len(rows) == 106
            and next(r for r in rows if r["id"] == "ID.AM-01")["comparison"] == "gap"
        )


LIFE = Lifecycle(
    weakness="sample",
    controls="sample",
    threat="sample",
    information="sample",
    context="sample",
    consequences="sample",
    criticality="high",
    evidence=["a" * 32],
)
VALUES = dict(
    weakness=4, controls=2, threat=4, exposure=4, sensitivity=3, consequences=5
)


@pytest.mark.parametrize("key", VALUES)
def test_missing(key):
    f = Factors(**{**VALUES, key: None})
    result = suggest(f, LIFE, Method())
    assert key in result["missing"] and result["score"] is None


def test_weight_and_validation():
    assert suggest(Factors(), None, Method())["score"] is None
    assert (
        suggest(Factors(**dict(VALUES, threat=1), weight=5), LIFE, Method())[
            "likelihood"
        ]
        == 2
    )
    for decision, likelihood in [("apply", 4), ("modify", 3), ("reject", None)]:
        f = Factors(**VALUES, decision=decision, reason="Auditor")
        assert review(f, LIFE, Method(), "unknown", likelihood, 5)["score"] == 20
        with pytest.raises(ValueError):
            review(
                f.model_copy(update={"reason": None}),
                LIFE,
                Method(),
                "unknown",
                likelihood,
                5,
            )
    with pytest.raises(ValueError):
        review(
            Factors(**VALUES, decision="apply", reason="bad"),
            LIFE,
            Method(),
            "unknown",
            1,
            5,
        )


def test_integrity_validation_and_history(tmp_path):
    backend = Backend(tmp_path / "workspace", tmp_path)
    current = {}

    def send(op, **data):
        response = backend.execute(
            Command(
                op=op,
                data=data,
                id=current.get("id"),
                revision=current.get("revision", 0),
            )
        )
        current.update(response["audit"])
        return response

    send(
        "create",
        organization="Demo",
        auditor="Reviewer",
        asset="Lab",
        scope="Lab",
        authorized=True,
        simulated=True,
    )
    send("upload", role="attachment", name="demo.txt", content="ZGVtbw==")
    ref = current["files"][0]
    key = ref["key"]
    link = "file/" + key
    profile = dict(
        ref="GV.OC-01",
        scope="Lab",
        status="partial",
        current="review",
        links=[link, link],
    )
    send("profile", **profile)
    assert current["profiles"]["GV.OC-01"]["links"] == [link]
    life = LIFE.model_dump()
    life["evidence"] = [key]
    draft = dict(
        lifecycle=life,
        likelihood=3,
        impact=5,
        rationale="Observed",
        validation="validated",
    )
    factors = dict(VALUES, decision="modify", reason="Specific context")
    response = send("save", risk="new", title="Demo", draft=draft, factors=factors)
    risk = current["risks"][0]
    assert risk["validation"] == "validated" and risk["score"] == 15
    assert response["history"][0]["detail"]["suggestion"]["score"] == 20
    assert current["suggestions"][risk["id"]]["inputs"]["decision"] == "modify"
    assert risk["treatment"] == "pending_review"
    backend.store.path(current, ref).write_bytes(b"tampered simulation")
    with pytest.raises(ValueError):
        send("profile", **profile)
    with pytest.raises(ValueError):
        send("save", risk=risk["id"], draft=draft, factors=factors)
    assert ref["sha256"] == hashlib.sha256(b"demo").hexdigest()


def test_profile_language_does_not_assert_compliance():
    row = dict(id="ID.AM-01", status="partial", comparison="gap")
    english = record(row, 0)[1]
    assert "Partial" in english and "complian" not in english.lower()
    assert "Partiel" in record(row, 1)[1]


def test_network_requires_separate_authorized_flows():
    view = dict(
        files=[
            dict(kind="local", key="net", sha256="a"),
            dict(kind="attachment", key="flow", sha256="b"),
        ],
        integrity={"net": "ok", "flow": "ok"},
        assets={"a": dict(history=[dict(ref="net")])},
        risks=[],
    )
    options = candidates(view)
    profile = dict(ref="ID.AM-03", links=["network/net"], status="partial")
    assert not supported(profile, view, options)
    assert not supported(
        dict(profile, links=["file/net"], status="pending"), view, options
    )
    assert not supported(dict(profile, flow_file="net"), view, options)
    profile["flow_file"] = "flow"
    assert supported(profile, view, options)
    view["files"][1]["sha256"] = "a"
    assert not supported(profile, view, options)
    view["files"][1]["sha256"] = "b"
    view["integrity"]["flow"] = "missing"
    assert not supported(profile, view, candidates(view))
    assert "completeness is unverified" in ROUTES["asset"][3]


def test_risk_reference_requires_documented_ratings():
    risk = dict(id="R", score=12, likelihood=3, impact=4, rationale="Reviewed scenario")
    view = dict(files=[], risks=[risk])
    assert "risk/R" in candidates(view)
    for change in [
        dict(likelihood=None),
        dict(impact=None),
        dict(score=8),
        dict(rationale=" "),
    ]:
        assert not candidates(dict(view, risks=[dict(risk, **change)]))
