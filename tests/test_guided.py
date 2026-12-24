"""Guided audit integration checks on isolated simulated sessions."""

import json
from io import BytesIO

import pytest
from pypdf import PdfReader

from cyberaudit.gui.report_data import package
from cyberaudit.gui.server import Backend, Command
from cyberaudit.gui.workflow import Publication

SCOPE = dict(
    confirmed=True,
    frameworks=["ancs", "iso", "nist"],
    controls=["5.9"],
    outcomes=["ID.AM-01"],
    required=["local"],
)


class Session:
    def __init__(self, path):
        self.path = path
        self.audit = {}
        self.restart()
        self.send(
            "create",
            organization="PrivateLab13",
            asset="Demo",
            scope="Training",
            auditor="Demo",
            simulated=True,
            authorized=True,
        )

    def restart(self):
        self.backend = Backend(self.path / "work", self.path)

    def send(self, op, **data):
        c = Command(
            op=op,
            data=data,
            id=self.audit.get("id"),
            revision=self.audit.get("revision", 0),
        )
        self.result = self.backend.execute(c)
        self.audit = self.result["audit"]
        return self.result["guided"]

    def scope(self):
        return self.send("guide", step=2, scope=SCOPE)

    def collect(self):
        self.scope()
        return self.send("local_snapshot", authorized=True)

    def controls(self):
        self.collect()
        key = self.audit["local_ref"]
        for fw in ("ancs", "iso"):
            self.send(
                "answer",
                framework=fw,
                ref="5.9",
                status="partial",
                justification="sample",
                final=True,
                evidence=[key],
            )
        self.send(
            "profile",
            ref="ID.AM-01",
            scope="Lab",
            current="One device",
            status="partial",
            links=self.result["guided"]["links"]["nist:ID.AM-01"],
        )
        return self.send("guide", step=5, reviewed=True)

    def report(self):
        return self.send(
            "report",
            sections=["executive", "mapping", "nist", "risk"],
            formats=["json", "pdf", "csv", "html"],
        )

    def risk(self, validate=True, approve=True):
        life = dict(
            criteria="10",
            context="LAN",
            information="ERP",
            criticality="high",
            controls="backup",
            weakness="single server",
            threat="outage",
            consequences="delay",
            evidence=[self.audit["local_ref"]],
            evaluation="16",
            plan="Test recovery",
            next_review="2030-01-01",
        )
        if approve:
            life.update(
                approval="approved",
                approver="Reviewer",
                reason="Simulation",
                decided_on="2025-02-02",
            )
        return self.send(
            "save",
            risk=next(iter(self.audit.get("scenarios", {})), "new"),
            title="Availability",
            draft=dict(
                lifecycle=life,
                validation="validated" if validate else "provisional",
                rationale="Simulated",
                owner="IT",
                treatment="mitigate",
                target="2030-02-02",
                likelihood=4,
                impact=4,
            ),
            factors=dict(
                threat=4,
                weakness=4,
                exposure=4,
                sensitivity=4,
                controls=2,
                consequences=4,
                decision="apply",
                reason="Reviewed",
            ),
        )


@pytest.fixture
def case(tmp_path):
    return Session(tmp_path)


@pytest.mark.parametrize(
    "change",
    [
        dict(confirmed=False),
        dict(frameworks=[]),
        dict(required=[]),
        dict(controls=["bad"]),
        dict(outcomes=["ID.AM-06"]),
    ],
)
def test_scope(case, change):
    with pytest.raises(ValueError):
        case.send("guide", step=2, scope={**SCOPE, **change})
    assert not case.audit["files"]


def test_unconfirmed(case):
    case.send("guide", step=1)
    for op, data in [
        ("guide", dict(step=3)),
        ("local_snapshot", dict(authorized=True)),
        ("local_preview", {}),
        ("upload", dict(role="attachment", name="f.txt", content="YQ==")),
    ]:
        with pytest.raises(ValueError):
            case.send(op, **data)
    assert not case.audit["files"]


def test_resume_legacy(case):
    case.send("local_snapshot", authorized=True)
    before = case.audit["files"]
    assert "guide" not in case.audit
    case.scope()
    case.send("guide", step=3)
    case.restart()
    status = case.send("open")
    assert case.audit["guide"]["step"] == 3 and case.audit["files"] == before
    assert status["states"][:3] == ["done", "done", "pending"]


def test_prefill_is_not_approval(case):
    s = case.collect()
    assert s["links"]["ancs:5.9"] == s["links"]["iso:5.9"] == [case.audit["local_ref"]]
    assert len(s["links"]["nist:ID.AM-01"]) == 1
    assert not any(s["decisions"].values()) and not case.audit.get("answers")
    assert s["states"][3] == "pending"
    assert case.send("guide", step=4, reviewed=True)["states"][2:4] == [
        "pending",
        "done",
    ]


def test_skip_reason_and_reopen(case):
    case.scope()
    for step, reason in [(1, "No"), (7, "No"), (2, "  ")]:
        with pytest.raises(ValueError):
            case.send("guide", step=step, skip=reason)
    s = case.send("guide", step=2, skip="PrivateSkip13")
    assert s["states"][1] == "skipped"
    case.restart()
    case.send("open")
    assert case.audit["guide"]["skipped"]["2"] == "PrivateSkip13"
    assert case.send("guide", step=2, skip="")["states"][1] == "pending"
    with pytest.raises(ValueError):
        case.send("guide", step=4, reviewed=True)


def test_estimate_and_approval(case):
    case.controls()
    s = case.risk(False, False)
    assert s["states"][4:6] == ["pending", "pending"]
    assert next(iter(case.audit["suggestions"].values()))["score"] == 16
    for i in [5, 6]:
        with pytest.raises(ValueError):
            case.send("guide", step=i, skip="Ignore")
    assert case.risk(True, False)["states"][4:6] == ["done", "pending"]
    assert case.risk()["states"][4:6] == ["done", "done"]


def test_full_guide(case):
    assert case.controls()["states"][:4] == ["done"] * 4
    case.risk()
    assert not case.send("guide", step=7)["complete"]
    assert case.report()["complete"]
    assert case.result["audits"][0]["complete"]
    persisted = {
        key: case.audit[key]
        for key in (
            "info",
            "guide",
            "files",
            "answers",
            "profiles",
            "drafts",
            "suggestions",
            "assets",
        )
    }
    case.restart()
    assert case.send("open")["complete"]
    assert all(case.audit[key] == value for key, value in persisted.items())
    assert all(status == "ok" for status in case.audit["integrity"].values())
    assert not case.send("guide", step=2, scope=dict(SCOPE, controls=["5.9", "5.18"]))[
        "complete"
    ]


def test_changed_original(case):
    case.controls()
    case.risk()
    case.report()
    store = case.backend.store
    ref = store.find(case.audit, case.audit["local_ref"])
    store.path(case.audit, ref).write_bytes(b"damaged demo")
    s = case.send("open")
    assert not case.result["audits"][0]["complete"]
    assert s["damaged"] and not s["links"] and s["states"][1:] == ["pending"] * 6
    with pytest.raises(ValueError):
        case.send("guide", step=2, skip="Ignore")


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_incomplete_exports(case, lang):
    case.scope()
    case.send("guide", step=4, skip="PrivateSkip13")
    assert not case.report()["complete"]
    pub = Publication(
        sections={"executive", "mapping", "nist"},
        formats={"html", "pdf", "csv", "json"},
    )
    files = package(case.audit, pub, lang)
    data = json.loads(files["assessment.json"])
    assert len(data["assessments"]) == 2 and len(data["nist"]) == 1
    phrase = "Incomplete audit" if lang == "en" else "Audit incomplet"
    for name in ["dashboard.html", "workflow.csv", "assessment.json"]:
        assert phrase.encode() in files[name]
    pdf = PdfReader(BytesIO(files[f"audit-{lang}.pdf"]))
    assert phrase in pdf.pages[0].extract_text()
    assert all(
        b"PrivateSkip13" not in b and b"PrivateLab13" not in b for b in files.values()
    )


def test_skip_justified_without_risks(case):
    case.controls()
    for n in (5, 6):
        case.send("guide", step=n, skip="No applicable risks")
    assert case.report()["states"] == ["done"] * 4 + ["skipped", "skipped", "done"]


def test_unconfirmed_choices_persist(case):
    case.send(
        "guide",
        step=1,
        draft=dict(frameworks=["nist"], required=[], outcomes=["ID.AM-01"]),
    )
    case.restart()
    s = case.send("open")
    assert (
        case.audit["guide"]["draft"]["outcomes"] == ["ID.AM-01"]
        and s["states"][0] == "pending"
    )
    with pytest.raises(ValueError):
        case.send("local_snapshot", authorized=True)
    case.scope()
    assert "draft" not in case.audit["guide"]
