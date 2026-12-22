import base64

import pytest

from cyberaudit.gui.server import Backend, Command
from cyberaudit.gui.workflow import Draft
from cyberaudit.risk.lifecycle import Lifecycle

PAIR = dict(likelihood=2, impact=3, basis="Interview")
CURRENT = dict(
    likelihood=4, impact=4, rationale="Observed", owner="Team", treatment="mitigate"
)
PLAN = dict(
    criteria="Review above 10",
    evaluation="Above limit",
    plan="Review settings",
    next_review="2030-05-10",
    approval="accepted",
    approver="Lead",
    decided_on="2025-02-02",
    reason="Within limit",
)
VERIFIED = dict(
    reassessed=PAIR, verifier="QA", verified_on="2025-02-01", evidence=["sample"]
)


@pytest.mark.parametrize(
    "change",
    [
        {"initial": dict(PAIR, impact=0)},
        {"forecast": dict(PAIR, likelihood=6)},
        {"initial": {"likelihood": 1}},
        {"forecast": dict(PAIR, impact=True)},
        {"reassessed": PAIR},
        dict(VERIFIED, evidence=[]),
        dict(VERIFIED, verifier=None),
        {"approval": "approved"},
        dict(PLAN, forecast=PAIR),
        dict(PLAN, **VERIFIED, decided_on="2025-01-01"),
        {"reviewed": "2025-01-02", "next_review": "2025-01-01"},
        {"observation": "orphan"},
        {"verified_on": "2099-01-01"},
    ],
)
def test_incomplete_lifecycle(change):
    with pytest.raises(ValueError):
        Draft(**CURRENT, lifecycle=change)


def test_independent_estimates():
    assert Draft(lifecycle={"initial": PAIR}).decision().impact is None
    assert Lifecycle().consequences is None
    for choice in ("accept", "mitigate", "avoid", "transfer"):
        life = Lifecycle(**PLAN, **VERIFIED, forecast=dict(PAIR, impact=1))
        draft = Draft(**(CURRENT | {"treatment": choice}), lifecycle=life)
        assert draft.decision().impact == 4
        assert life.reassessed.score == 6 and life.forecast.score == 2


def test_non_windows_scenario(tmp_path):
    backend = Backend(tmp_path / "workspace", tmp_path)
    audit = backend.execute(
        Command(
            op="create",
            data=dict(
                organization="Demo",
                asset="Office",
                auditor="Reviewer",
                scope="Office",
                authorized=True,
            ),
        )
    )["audit"]

    def submit(op, **data):
        return backend.execute(
            Command(op=op, id=audit["id"], revision=audit["revision"], data=data)
        )["audit"]

    audit = submit("matrix", thresholds=[3, 7, 14])
    with pytest.raises(ValueError):
        submit("matrix", thresholds=[5, 5, 10])
    audit = submit(
        "upload",
        role="attachment",
        name="review.txt",
        content=base64.b64encode(b"review").decode(),
    )
    key = audit["files"][0]["key"]
    life = PLAN | VERIFIED | dict(evidence=[key], initial=PAIR)
    for invalid in (dict(asset="missing"), dict(evidence=["f" * 32])):
        with pytest.raises(ValueError):
            submit(
                "save",
                risk="new",
                title="Service interruption",
                draft=dict(CURRENT, lifecycle=life | invalid),
            )
    draft = dict(CURRENT, lifecycle=life)
    audit = submit("save", risk="new", title="Service interruption", draft=draft)
    (risk,) = audit["risks"]
    assert risk["score"] == 16 and risk["severity"] == "critical"
    for framework in ("ancs", "iso"):
        audit = submit(
            "answer",
            framework=framework,
            ref="5.1",
            final=False,
            status="partial",
            risk=risk["id"],
        )
    audit = submit("open")
    assert len(audit["answers"]) == 2
    assert audit["drafts"][risk["id"]]["lifecycle"]["approval"] == "accepted"
    backend.store.path(audit, audit["files"][0]).write_bytes(b"changed")
    with pytest.raises(ValueError):
        submit("save", risk=risk["id"], draft=draft)
