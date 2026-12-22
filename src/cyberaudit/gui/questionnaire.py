"""Auditor decisions scoped to a single audit, framework and control."""

from typing import Annotated, Literal

from pydantic import Field, StrictBool

from cyberaudit.evidence.integrity import Frozen

from .store import State, now
from .workflow import Key, Upload, Workflow

Note = Annotated[str, Field(max_length=4000)]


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
    upload: Upload | None = None


def save(
    flow: Workflow, audit: State, data: State, catalog: State, view: State
) -> State:
    answer = Answer.model_validate(data)
    if not any(row["ref"] == answer.ref for row in catalog["controls"]):
        raise ValueError("Unknown control")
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
    if answer.final and (answer.status == "unassessed" or not (keys or answer.upload)):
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
    return {
        k: record[k]
        for k in ("framework", "ref", "status", "final", "risk", "evidence")
    }
