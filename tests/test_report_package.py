"""Disclosure and cross-module invariants on simulated data only."""

import base64
import json
import re
from io import BytesIO

import pytest
from pypdf import PdfReader

from cyberaudit.gui.report_data import package, snapshot, spreadsheet
from cyberaudit.gui.workflow import Publication

ALL = [
    "executive",
    "technical",
    "inventory",
    "mapping",
    "iso27001",
    "risk",
    "remediation",
    "integrity",
]
PRIVATE = "CanaryValue"


def example():
    answer = dict(
        final=True, status="na", justification=PRIVATE, evidence=["f"], risk="R-1"
    )
    estimate = dict(likelihood=1, impact=3, basis=PRIVATE)
    return dict(
        info=dict(simulated=True, organization=PRIVATE, asset=PRIVATE, scope=PRIVATE),
        integrity={"f": "ok"},
        files=[
            dict(
                key="f",
                kind="local",
                sha256="a" * 64,
                date="2026-01-01",
                size=10,
                original_name=PRIVATE,
            )
        ],
        assets={
            "a": dict(
                owner=PRIVATE,
                device=PRIVATE,
                criticality="high",
                history=[
                    dict(
                        source="local",
                        ref="f",
                        status="up",
                        hostname=PRIVATE,
                        ips=["192.0.2.14"],
                        mac=PRIVATE,
                        observed="2026-01-01",
                    )
                ],
            )
        },
        local_ref="f",
        interfaces=[
            dict(
                name=PRIVATE,
                connected=True,
                ips=["192.0.2.14"],
                mac=PRIVATE,
                gateway=[],
                dns=[],
            )
        ],
        availableSources=["local"],
        rows=[],
        preview=[],
        answers={"ancs:5.1": answer, "iso:5.1": answer},
        drafts={
            "R-1": dict(
                lifecycle=dict(
                    asset="a",
                    forecast=estimate,
                    reassessed=estimate,
                    plan=PRIVATE,
                    evidence=["f"],
                    approval="accepted",
                    context=PRIVATE,
                )
            )
        },
        risks=[
            dict(
                id="R-1",
                finding=PRIVATE,
                score=12,
                likelihood=4,
                impact=3,
                severity="high",
                validation="provisional",
                progress="open",
                notes=PRIVATE,
                owner=PRIVATE,
            )
        ],
    )


@pytest.mark.parametrize("mode", ["strict", "targeted", "none"])
def test_all_formats(mode):
    data = example()
    files = package(
        data,
        Publication(
            sections=ALL,
            formats=["html", "pdf", "json", "csv"],
            mode=mode,
            terms=[PRIVATE],
            objectives=PRIVATE,
        ),
        "fr",
    )
    for name, body in files.items():
        if name.endswith(".pdf"):
            assert base64.b64encode(body) in files["dashboard.html"]
            body = " ".join(
                page.extract_text() for page in PdfReader(BytesIO(body)).pages
            ).encode()
        if mode != "none":
            assert PRIVATE.encode() not in body and b"192.0.2.14" not in body
        elif name != "technical.csv":
            assert PRIVATE.encode() in body
    assert data["info"]["asset"] == PRIVATE
    assert json.loads(files["assessment.json"])["redaction"] == mode


def test_cross_framework_identity_and_counts():
    data = snapshot(example(), Publication(sections=ALL, formats=["json"]))
    assert len(data["register"]) == len(data["remediation"]) == 1
    assert len(data["assessments"]) == 186
    assert sum(r["status"] == "na" for r in data["assessments"]) == 2
    assert sum(r["mapped"] for r in data["coverage"]) == 40
    assert sum(r.get("unassessed", 0) for r in data["coverage"]) == 184
    assert data["register"][0]["reassessed"]["score"] == 3


def test_modified_evidence():
    audit = example()
    audit["integrity"]["f"] = "modified"
    data = snapshot(audit, Publication(sections=ALL, formats=["json"]))
    assert not data["interfaces"] and not data["observations"]
    assert "reassessed" not in data["register"][0]
    assert data["register"][0]["approval"] == "review"
    assert all(c["status"] == "unassessed" for c in data["assessments"])
    assert data["evidence"][0]["integrity"] == "modified"


def test_selection_and_incomplete():
    data = example()
    data.update(risks=[], assets={}, answers={}, files=[], integrity={})
    files = package(
        data,
        Publication(sections=["inventory"], formats=["html", "pdf", "csv", "json"]),
        "en",
    )
    assert set(files) == {
        "dashboard.html",
        "assets.csv",
        "audit-en.pdf",
        "audit-fr.pdf",
        "assessment.json",
    }
    assert set(json.loads(files["assessment.json"])) == {
        "simulated",
        "generated",
        "redaction",
        "sections",
        "assets",
    }
    assert b"No records available" in files["dashboard.html"]


def test_escape_and_csv():
    audit = example()
    audit["info"]["organization"] = "</main><script>BAD()</script>"
    html = package(
        audit, Publication(sections=["executive"], formats=["html"], mode="none"), "en"
    )["dashboard.html"]
    assert not re.search(b"<script>BAD", html)
    assert b"&lt;script&gt;" in html
    assert b"' =1+1" in spreadsheet([dict(value=" =1+1")], "en", [])
