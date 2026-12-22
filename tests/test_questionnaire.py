import base64
from collections import Counter

import pytest

from cyberaudit.gui.assessment import catalog
from cyberaudit.gui.questionnaire import save
from cyberaudit.gui.server import Backend, Command
from cyberaudit.gui.store import Store, uid
from cyberaudit.gui.workflow import Workflow


def test_technical_approvals():
    controls = catalog(published=True)["controls"]
    assert Counter(c["ref"][0] for c in controls) == dict(zip("5678", [37, 8, 14, 34]))
    for language in (0, 1):
        assert len({c["question"][language] for c in controls}) == 93
        assert all(c["expected"][language] for c in controls)
    refs = {
        k: link
        for c in controls
        for link in c["links"]
        for k in link["approvedReferences"].values()
    }
    assert set(refs) == {
        f"{prefix}-D{i:02}"
        for prefix, n in (("ANCS", 22), ("27002", 38))
        for i in range(1, n + 1)
    }
    assert all(link["status"] == "approved_reference" for link in refs.values())
    assert sum(bool(link.get("condition")) for link in refs.values()) == 8
    assert refs["ANCS-D15"] == refs["27002-D31"]
    assert "claimed" in refs["ANCS-D15"]["reason"][0]
    assert "Names are not collected" in refs["27002-D07"]["isoReason"][0]
    assert "do not establish patch history" in refs["27002-D10"]["isoReason"][0]


def document():
    return dict(
        role="attachment",
        name="audit.txt",
        content=base64.b64encode(b"record").decode(),
    )


def test_resume(tmp_path):
    service = Backend(tmp_path / "workspace", tmp_path)
    info = dict(
        organization="Example",
        asset="Office",
        auditor="Reviewer",
        scope="Office",
        authorized=True,
    )
    a = service.execute(Command(op="create", data=info))["audit"]

    def submit(data):
        return service.execute(
            Command(op="answer", id=a["id"], revision=a["revision"], data=data)
        )["audit"]

    draft = dict(
        framework="ancs",
        ref="5.1",
        status="unassessed",
        final=False,
        notes="sample",
        upload=document(),
    )
    updated = submit(draft)
    with pytest.raises(ValueError):
        submit(draft)
    a = updated
    key = a["files"][0]["key"]
    assert a["answers"]["ancs:5.1"]["evidence"] == [key]
    a = submit(
        dict(
            draft,
            upload=None,
            evidence=[key],
            status="na",
            final=True,
            justification="Outside scope",
        )
    )
    result = Backend(tmp_path / "workspace", tmp_path).execute(
        Command(op="open", id=a["id"])
    )["audit"]
    assert result["answers"] == a["answers"]
    assert len(result["answers"]) == 1
    assert result["answers"]["ancs:5.1"]["final"]
    service.store.path(a, a["files"][0]).write_bytes(b"changed")
    with pytest.raises(ValueError):
        submit(
            dict(
                draft,
                upload=None,
                evidence=[key],
                status="partial",
                final=True,
                justification="gap",
            )
        )


@pytest.mark.parametrize(
    "change",
    [
        {"framework": "other"},
        {"ref": "5.38"},
        {"status": "unknown"},
        {"status": "unassessed"},
        {"justification": " "},
        {"upload": None},
        {"final": False, "status": "na", "justification": ""},
        {"risk": "missing"},
        {"evidence": ["a" * 32]},
        {"upload": dict(document(), role="native")},
        {"upload": dict(document(), content="!")},
    ],
)
def test_reject(tmp_path, change):
    flow = Workflow(Store(tmp_path), tmp_path)
    audit = dict(files=[], id=uid())
    data = dict(
        framework="iso",
        ref="8.1",
        status="compliant",
        final=True,
        justification="checked",
        upload=document(),
    )
    with pytest.raises(ValueError):
        save(flow, audit, data | change, catalog(), dict(risks=[]))
    assert not audit["files"] and "answers" not in audit


def test_shared_risk(tmp_path):
    flow = Workflow(Store(tmp_path), tmp_path)
    audit = dict(files=[], id=uid())
    view = dict(risks=[dict(id="R-123456789ABC")])
    for framework in ("iso", "ancs"):
        data = dict(
            framework=framework,
            ref="8.1",
            status="noncompliant",
            final=True,
            justification="exceptions",
            risk=view["risks"][0]["id"],
            upload=document(),
        )
        save(flow, audit, data, catalog(), view)
    assert len(audit["answers"]) == 2 and len(view["risks"]) == 1
    assert len({r["risk"] for r in audit["answers"].values()}) == 1
