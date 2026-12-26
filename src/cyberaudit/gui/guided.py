"""Guided navigation and completion derived from existing audit records."""

from typing import Literal

from pydantic import Field, StrictBool

from cyberaudit.evidence.integrity import Frozen

from . import assessment, profiles
from .core import CORE
from .store import State


class Choices(Frozen):
    frameworks: list[Literal["ancs", "iso", "nist"]] = Field(max_length=3)
    controls: list[str] = Field(default_factory=list, max_length=93)
    outcomes: list[str] = Field(default_factory=list, max_length=106)
    required: list[Literal["audit", "local", "csv", "nmap", "attachment"]] = Field(
        max_length=5
    )


class Scope(Choices):
    confirmed: StrictBool


class Move(Frozen):
    draft: Choices | None = None
    step: int = Field(strict=True, ge=1, le=7)
    scope: Scope | None = None
    skip: str | None = Field(default=None, max_length=400)
    reviewed: StrictBool = False


def distinct_findings(rows: list[State]) -> list[State]:
    """Collapse repeated provider observations without changing stored evidence."""
    seen: set[tuple[str, str, str, str]] = set()
    result = []
    for row in rows:
        key = (
            str(row.get("provider", "")),
            str(row.get("control", "")),
            str(row.get("status", "")),
            str(row.get("observed", "")),
        )
        if key not in seen:
            seen.add(key)
            result.append(row)
    return result


def mappings(view: State, scope: State) -> dict[str, list[str]]:
    """Only eligible observations can prefill evidence. Never assign a decision."""
    result: dict[str, list[str]] = {}
    for c in assessment.catalog(published=True)["controls"]:
        if scope["controls"] and c["ref"] not in scope["controls"]:
            continue
        for link in c["links"]:
            source = link["source"]
            if source not in view["availableSources"]:
                continue
            files = set()
            for row in view["rows"]:
                if (
                    row["control"] == source
                    and row["status"] in {"PASS", "PARTIAL", "FAIL"}
                    and any(x["framework"] == "ANCS" for x in row["links"])
                ):
                    files.add(view["native" if row["provider"] == "native" else "csv"])
            for asset in view.get("assets", {}).values():
                for h in asset["history"]:
                    if (
                        h["source"] == source
                        or (source == "owner" and asset["owner"].strip())
                        or (
                            source == "criticality"
                            and asset["criticality"] != "unknown"
                        )
                    ):
                        files.add(h["ref"])
            for fw in scope["frameworks"]:
                if fw in link.get("approvedReferences", {}):
                    key = fw + ":" + c["ref"]
                    result[key] = sorted(
                        set(result.get(key, []))
                        | {f for f in files if view["integrity"].get(f) == "ok"}
                    )
    if "nist" in scope["frameworks"]:
        for key in profiles.candidates(view):
            route = profiles.ROUTES.get(key.split("/")[0])
            if route and (not scope["outcomes"] or route[0] in scope["outcomes"]):
                result.setdefault("nist:" + route[0], []).append(key)
    return {k: v for k, v in result.items() if v}


def progress(view: State) -> State:
    g = view.get("guide", {})
    scope = g.get("scope", {})
    checks = view["integrity"]
    files = {f["key"]: f["kind"] for f in view["files"]}

    def intact(keys: list[str]) -> bool:
        return all(checks.get(k) == "ok" for k in keys)

    kinds = {kind for key, kind in files.items() if checks.get(key) == "ok"}
    missing = sorted(set(scope.get("required", [])) - kinds)
    damaged = sum(
        checks.get(k) != "ok"
        for k, v in files.items()
        if v in {"audit", "attachment", "local", "csv", "scope", "nmap"}
    )
    decisions: dict[str, bool] = {}
    options = profiles.candidates(view)
    for fw in scope.get("frameworks", []):
        if fw == "nist":
            for ref in scope["outcomes"] or CORE:
                p = view.get("profiles", {}).get(ref, {})
                decisions["nist:" + ref] = bool(
                    p.get("status") in {"absent", "partial", "met", "na"}
                    and p.get("current", "").strip()
                    and (
                        p["status"] in {"absent", "na"}
                        or p.get("links")
                        or p.get("flow_file")
                    )
                    and intact(p.get("evidence", []))
                    and profiles.supported(p, view, options)
                    and (
                        not p.get("target") or p.get("comparison") in {"gap", "aligned"}
                    )
                )
        else:
            for ref in scope["controls"] or [
                r["ref"] for r in assessment.catalog()["controls"]
            ]:
                k = fw + ":" + ref
                d = view.get("answers", {}).get(k, {})
                decisions[k] = bool(
                    d.get("final")
                    and (
                        d.get("status") == "na"
                        and d.get("justification", "").strip()
                        or d.get("evidence")
                        and intact(d["evidence"])
                    )
                )
    links = mappings(view, scope) if scope else {}
    risks = [r for r in view["risks"] if r["validation"] != "evidence"]
    pending = []
    actions = []
    for r in risks:
        key = r["id"]
        draft = view["drafts"].get(key, {})
        life = draft.get("lifecycle") or {}
        evidence = list(life.get("evidence", []))
        if life.get("observation"):
            evidence.append(life["observation"])
        if not (
            r.get("score")
            and r["validation"] == "validated"
            and draft.get("rationale")
            and intact(evidence)
        ):
            pending.append(key)
        if key in pending or not (
            draft.get("owner")
            and draft.get("target")
            and draft.get("treatment") != "pending_review"
            and life.get("plan")
            and life.get("approval") in {"approved", "accepted"}
        ):
            actions.append(key)
    confirmed = bool(
        scope and view["info"].get("authorized") and scope.get("confirmed")
    )
    done = [
        confirmed,
        confirmed and not missing and not damaged,
        bool(decisions) and all(decisions.values()),
        bool(g.get("reviewed") and links and not damaged),
        bool(risks) and not pending and not damaged,
        bool(risks) and not actions and not damaged,
    ]
    skipped = g.get("skipped", {})
    states = ["done" if ok else "pending" for ok in done]
    for step in skipped:
        i = int(step) - 1
        if (
            i in (1, 2, 3, 4, 5)
            and not (i in (4, 5) and risks)
            and not (i == 1 and damaged)
        ):
            states[i] = "skipped"
    report = g.get("report", [])
    states.append(
        "done" if "pending" not in states and report and intact(report) else "pending"
    )
    return dict(
        states=states,
        missing=missing,
        damaged=damaged,
        decisions=decisions,
        links=links,
        findings=distinct_findings(view["rows"]),
        risks=pending,
        actions=actions,
        complete="pending" not in states,
    )


def move(a: State, data: State, view: State) -> State:
    m = Move.model_validate(data)
    g = a.setdefault("guide", {"step": 1, "skipped": {}})
    if m.draft:
        if m.step != 1 or m.scope or m.skip is not None or m.reviewed:
            raise ValueError
        if (
            set(m.draft.controls) - {r["ref"] for r in assessment.catalog()["controls"]}
            or set(m.draft.outcomes) - CORE.keys()
        ):
            raise ValueError
        g.clear()
        g.update(step=1, draft=m.draft.model_dump(), skipped={})
    if m.scope and (m.skip is not None or m.reviewed):
        raise ValueError
    if m.scope:
        s = m.scope
        if (
            not s.confirmed
            or not s.frameworks
            or not s.required
            or not a["info"]["authorized"]
            or set(s.controls) - {r["ref"] for r in assessment.catalog()["controls"]}
            or set(s.outcomes) - CORE.keys()
        ):
            raise ValueError
        if (
            not set(s.frameworks) & {"ancs", "iso"}
            and s.controls
            or "nist" not in s.frameworks
            and s.outcomes
        ):
            raise ValueError
        if g.get("scope") != s.model_dump():
            g.clear()
            g.update(scope=s.model_dump(), skipped={})
    if not g.get("scope") and (m.step != 1 or m.skip is not None or m.reviewed):
        raise ValueError
    if m.skip is not None:
        if m.reviewed:
            raise ValueError
        if m.step in (1, 7) or m.skip and not m.skip.strip():
            raise ValueError
        if m.skip:
            if progress(view)["states"][m.step - 1] == "done":
                raise ValueError
            if m.step in (5, 6) and any(
                r["validation"] != "evidence" for r in view["risks"]
            ):
                raise ValueError
            if m.step == 2 and progress(view)["damaged"]:
                raise ValueError
            g["skipped"][str(m.step)] = m.skip.strip()
        else:
            g["skipped"].pop(str(m.step), None)
        g.pop("report", None)
    if m.reviewed:
        if not mappings(view, g["scope"]):
            raise ValueError
        g["reviewed"] = True
        g["skipped"].pop("4", None)
        g.pop("report", None)
    g["step"] = m.step
    return m.model_dump(exclude_none=True)


def changed(a: State, op: str, old_files: int) -> None:
    g = a.get("guide")
    if not g or op in {"guide", "manifest"}:
        return
    if op == "report":
        g["report"] = [
            f["key"] for f in a["files"][old_files:] if f["kind"] == "report"
        ]
        return
    g.pop("report", None)
    if op in {
        "scan",
        "upload",
        "combine",
        "network_import",
        "local_snapshot",
        "asset_edit",
        "questionnaire_import",
        "document_import",
    } or (
        op in {"answer", "save", "matrix"}
        and "nist" in g.get("scope", {}).get("frameworks", [])
        and (
            not g["scope"]["outcomes"]
            or ("PR.AA-05" if op == "answer" else "ID.RA-04") in g["scope"]["outcomes"]
        )
    ):
        g.pop("reviewed", None)
        g["skipped"].pop("4", None)
    for step, ops in {
        "2": {"scan", "upload", "network_import", "local_snapshot"},
        "3": {"answer", "profile"},
        "5": {"save"},
        "6": {"save"},
    }.items():
        if op in ops:
            g["skipped"].pop(step, None)
