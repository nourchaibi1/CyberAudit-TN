"""Local, reproducible assistance. Inputs are auditor ratings, never inferred from prose."""

from typing import Literal

from cyberaudit.evidence.integrity import Frozen
from cyberaudit.risk.engine import Dimension, Method, Text
from cyberaudit.risk.lifecycle import Lifecycle

from .store import State


class Factors(Frozen):
    exposure: Dimension | None = None
    sensitivity: Dimension | None = None
    weakness: Dimension | None = None
    controls: Dimension | None = None
    threat: Dimension | None = None
    consequences: Dimension | None = None
    weight: Dimension = 1
    decision: Literal["review", "apply", "modify", "reject"] = "review"
    reason: Text | None = None


IMPORTANCE = {"low": 1, "medium": 3, "high": 4, "critical": 5}


def reviewed_scenarios(view: State, catalog: State) -> list[State]:
    """Create risk starting points only from finalized, intact control findings."""
    controls = {item["ref"]: item for item in catalog["controls"]}
    grouped: dict[str, State] = {}
    integrity = view["integrity"]
    for key, answer in view.get("answers", {}).items():
        if not answer.get("final") or answer.get("status") not in {
            "partial",
            "noncompliant",
        }:
            continue
        refs = answer.get("evidence", [])
        if (
            not refs
            or any(integrity.get(ref) != "ok" for ref in refs)
            or answer.get("risk")
        ):
            continue
        framework, ref = key.split(":", 1)
        control = controls.get(ref)
        if not control:
            continue
        item = grouped.setdefault(
            ref,
            dict(
                ref=ref,
                title=control["summary"][0],
                frameworks=[],
                statuses=[],
                evidence=[],
                recommendation="",
                affected_assets=[],
                missing=[
                    "threat",
                    "potential consequences",
                    "business context",
                    "exposure",
                    "impact",
                ],
                score=None,
            ),
        )
        item["frameworks"].append(framework)
        item["statuses"].append(answer["status"])
        item["evidence"] = sorted(set(item["evidence"]) | set(refs))
        item["recommendation"] = item["recommendation"] or answer.get(
            "recommendation", ""
        )
        for asset_id, asset in view.get("assets", {}).items():
            if any(row["ref"] in refs for row in asset["history"]):
                item["affected_assets"].append(
                    dict(id=asset_id, criticality=asset["criticality"])
                )
    return list(grouped.values())


def suggest(
    f: Factors, life: Lifecycle | None, method: Method, asset: str = "unknown"
) -> State:
    d = life or Lifecycle()
    importance = IMPORTANCE.get(d.criticality) or IMPORTANCE.get(asset)
    missing = [
        k
        for k in (
            "exposure",
            "sensitivity",
            "weakness",
            "controls",
            "threat",
            "consequences",
        )
        if not getattr(f, k)
    ]
    for k in (
        "weakness",
        "controls",
        "threat",
        "consequences",
        "information",
        "context",
    ):
        if not getattr(d, k):
            missing.append("life_" + k)
    if not importance:
        missing.append("criticality")
    files = sorted(set(d.evidence) | ({d.observation} if d.observation else set()))
    if not files:
        missing.append("evidence")
    probability = impact = score = None
    if (
        not missing
        and f.exposure
        and f.weakness
        and f.controls
        and f.threat
        and f.consequences
        and f.sensitivity
        and importance
    ):
        divisor = 3 + f.weight
        probability = (
            f.exposure
            + f.weakness
            + 6
            - f.controls
            + f.weight * f.threat
            + divisor // 2
        ) // divisor
        impact = max(importance, f.sensitivity, f.consequences)
        score = probability * impact
    return dict(
        inputs=f.model_dump(),
        importance=importance,
        missing=missing,
        evidence=files,
        likelihood=probability,
        impact=impact,
        score=score,
        severity=method.classify(score) if score else "unscored",
        confidence="limited" if missing else "qualified",
        rule="L = round((E + W + 6 − C + w × T)/(3 + w)), I = max(A, S, B)",
    )


def review(
    f: Factors,
    life: Lifecycle | None,
    method: Method,
    asset: str,
    likelihood: int | None,
    impact: int | None,
) -> State:
    result = suggest(f, life, method, asset)
    if f.decision != "review" and not f.reason:
        raise ValueError("Justify the decision")
    if f.decision in ("apply", "modify"):
        same = (likelihood, impact) == (result["likelihood"], result["impact"])
        if (
            not result["score"]
            or not likelihood
            or not impact
            or same != (f.decision == "apply")
        ):
            raise ValueError("Check suggested values")
    return result
