"""Auditor decisions scoped to a single audit, framework and control."""

from typing import Annotated, Literal

from pydantic import Field, StrictBool

from cyberaudit.evidence.integrity import Frozen

from .store import State, now
from .workflow import Key, Upload, Workflow

Note = Annotated[str, Field(max_length=4000)]


def suggest(view: State, catalog: State, framework: str, ref: str) -> State:
    """Prepare a conservative answer hint from intact, approved source links."""
    control = next((row for row in catalog["controls"] if row["ref"] == ref), None)
    if control is None or framework not in {"ancs", "iso"}:
        raise ValueError("Unknown framework control")
    links = [
        link
        for link in control["links"]
        if framework in link.get("approvedReferences", {})
    ]
    sources = {link["source"] for link in links}
    rows = []
    evidence = []
    for row in view["rows"]:
        if row["control"] not in sources or row["status"] not in {
            "PASS",
            "PARTIAL",
            "FAIL",
        }:
            continue
        file_key = view.get("native" if row["provider"] == "native" else "csv", "")
        if not file_key or view["integrity"].get(file_key) != "ok":
            continue
        rows.append(row)
        evidence.append(file_key)
    statuses = {row["status"] for row in rows}
    conflict = "PASS" in statuses and bool(statuses & {"PARTIAL", "FAIL"})
    conditional = any(link.get("condition") for link in links)
    status = (
        "unassessed"
        if conditional or conflict
        else "noncompliant"
        if "FAIL" in statuses
        else "partial"
        if "PARTIAL" in statuses
        else "unassessed"
    )
    return dict(
        framework=framework,
        ref=ref,
        status=status,
        evidence=sorted(set(evidence)),
        findings=[
            dict(
                name=row["name"],
                status=row["status"],
                source=row["provider"],
                collected=row["collected"],
            )
            for row in rows
        ],
        conflict=conflict,
        conditional=conditional,
        sufficiency="conflicting"
        if conflict
        else "conditional"
        if conditional
        else "limited"
        if rows
        else "insufficient",
        limitations=[link["limit"] for link in links],
        auditor_validated=False,
    )


class Answer(Frozen):
    framework: Literal["ancs", "iso"]
    ref: str
    status: Literal["unassessed", "compliant", "partial", "noncompliant", "na"]
    final: StrictBool
    justification: Note = ""
    notes: Note = ""
    recommendation: Note = ""
    evidence: list[Key] = Field(default_factory=list, max_length=100)
    risk: str = ""
    verification_requested: StrictBool = False
    upload: Upload | None = None


class GroupItem(Frozen):
    ref: str
    status: Literal["unassessed", "compliant", "partial", "noncompliant", "na"]
    final: StrictBool
    justification: Note = ""
    notes: Note = ""
    recommendation: Note = ""
    evidence: list[Key] = Field(default_factory=list, max_length=100)
    risk: str = ""
    verification_requested: StrictBool = False


class GroupAnswer(Frozen):
    framework: Literal["ancs", "iso"]
    answers: list[GroupItem] = Field(min_length=2, max_length=93)
    confirmed: StrictBool


def save_group(
    flow: Workflow, audit: State, data: State, catalog: State, view: State
) -> State:
    group = GroupAnswer.model_validate(data)
    refs = [item.ref for item in group.answers]
    if not group.confirmed or len(set(refs)) != len(refs):
        raise ValueError("Explicit group confirmation is required")
    controls = {row["ref"]: row for row in catalog["controls"]}
    if any(ref not in controls for ref in refs):
        raise ValueError("Unknown control")
    output = []
    for item in group.answers:
        output.append(
            save(
                flow,
                audit,
                dict(
                    framework=group.framework,
                    **item.model_dump(),
                ),
                catalog,
                view,
            )
        )
    return {"confirmed": True, "answers": output}


def save(
    flow: Workflow, audit: State, data: State, catalog: State, view: State
) -> State:
    answer = Answer.model_validate(data)
    if not any(row["ref"] == answer.ref for row in catalog["controls"]):
        raise ValueError("Unknown control")
    if answer.final and answer.verification_requested:
        raise ValueError("A control awaiting verification cannot be finalized")
    if answer.risk and not any(r["id"] == answer.risk for r in view["risks"]):
        raise ValueError("Unknown risk")
    keys = list(dict.fromkeys(answer.evidence))
    for key in keys:
        if flow.store.find(audit, key)["kind"] not in {
            "attachment",
            "audit",
            "csv",
            "nmap",
            "local",
        }:
            raise ValueError("Expected original evidence")
        flow.store.read(audit, key)
    if answer.final and (
        answer.status == "unassessed"
        or answer.status != "na"
        and not (keys or answer.upload)
    ):
        raise ValueError("A decision and evidence are required")
    if (answer.final or answer.status == "na") and not answer.justification.strip():
        raise ValueError("Explain this decision")
    if answer.upload:
        if answer.upload.role != "attachment" or len(keys) >= 100:
            raise ValueError("Expected an attachment")
        flow.upload(audit, answer.upload)
        keys.append(audit["files"][-1]["key"])
    record = answer.model_dump(exclude={"upload"})
    record.update(evidence=keys, updated=now())
    audit.setdefault("answers", {})[f"{answer.framework}:{answer.ref}"] = record
    audit.get("imports", {}).pop(f"{answer.framework}:{answer.ref}", None)
    return {
        k: record[k]
        for k in ("framework", "ref", "status", "final", "risk", "evidence")
    }
