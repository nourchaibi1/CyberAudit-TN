"""One risk per reconciled observation. No implied business scores."""

from collections import Counter
from datetime import date
from hashlib import sha256
from typing import Annotated, Literal, Self

from pydantic import Field, StrictInt, StringConstraints, model_validator

from cyberaudit.evidence.integrity import Frozen
from cyberaudit.evidence.redaction import MASK
from cyberaudit.unified.models import Dataset, Observation

LEVELS = ("low", "medium", "high", "critical")
COLORS = dict(zip(LEVELS, ("#86d9ae", "#f6da70", "#ffab64", "#f48181"), strict=True))
Dimension = Annotated[int, Field(strict=True, ge=1, le=5)]
Text = Annotated[
    str,
    StringConstraints(
        strict=True,
        strip_whitespace=True,
        min_length=1,
        max_length=400,
        pattern=r"^[^\x00-\x1f\x7f]+$",
    ),
]
Days = Annotated[int, Field(strict=True, ge=1, le=87600)]


class Method(Frozen):
    thresholds: tuple[StrictInt, StrictInt, StrictInt] = (5, 10, 17)
    hours: tuple[Days, Days, Days, Days, Days] = (2160, 720, 168, 24, 72)

    @model_validator(mode="after")
    def ordered(self) -> Self:
        m, h, c = self.thresholds
        low, medium, high, start, end = self.hours
        if not 1 < m < h < c <= 25 or not low >= medium >= high >= end >= start:
            raise ValueError("Invalid thresholds or suggested hours")
        return self

    def classify(self, score: int) -> str:
        if type(score) is not int or not 1 <= score <= 25:
            raise ValueError("Score outside matrix")
        return LEVELS[sum(score >= n for n in self.thresholds)]

    def window(self, level: str, days: str) -> str:
        if level == "critical":
            return f"{self.hours[3]}–{self.hours[4]} h"
        hours = self.hours[LEVELS.index(level)]
        return f"{hours // 24} {days}" if hours % 24 == 0 else f"{hours} h"


class Decision(Frozen):
    notes: Text | None = None
    confidence: Literal["limited", "qualified", "observed"] | None = None
    progress: Literal["open", "in_progress", "pending_verification", "closed"] = "open"
    likelihood: Dimension | None = None
    impact: Dimension | None = None
    rationale: Text | None = None
    validation: Literal["provisional", "validated"] = "provisional"
    owner: Text | None = None
    target: date | None = Field(default=None, strict=True)
    treatment: Literal["mitigate", "accept", "avoid", "transfer", "pending_review"] = (
        "pending_review"
    )

    @model_validator(mode="before")
    @classmethod
    def calendar(cls, value: object) -> object:
        if isinstance(value, dict) and isinstance(value.get("target"), str):
            parsed = date.fromisoformat(value["target"])
            if parsed.isoformat() != value["target"]:
                raise ValueError("Use YYYY-MM-DD")
            return {**value, "target": parsed}
        return value

    @model_validator(mode="after")
    def complete(self) -> Self:
        if self.progress == "closed" and not self.notes:
            raise ValueError("Closure requires notes")
        if (
            (self.likelihood is None) != (self.impact is None)
            or (self.impact and not self.rationale)
            or (self.validation == "validated" and not self.impact)
        ):
            raise ValueError("Scores require both dimensions and rationale")
        return self


class Review(Frozen):
    session: str
    method: Method = Method()
    decisions: dict[str, Decision] = Field(default_factory=dict)


def identifier(row: Observation) -> str:
    return "R-" + sha256(f"{row.uid}|{row.source}".encode()).hexdigest()[:12].upper()


def eligible(row: Observation) -> bool:
    return (
        row.status in ("FAIL", "PARTIAL")
        and not row.conflict
        and not row.duplicate_of
        and "default" not in row.limitations
        and "missing observation" not in row.limitations
        and not row.missing_observation
    )


class Risk(Frozen):
    id: str
    row: Observation
    decision: Decision
    score: int | None
    severity: str
    validation: str
    confidence: str


class Register:
    def __init__(self, bundle: Dataset, review: Review | None = None):
        review = review or Review(session=bundle.session)
        if review.session != bundle.session:
            raise ValueError("Wrong session")
        self.method = review.method
        self.baseline = bundle.baseline
        self.items: list[Risk] = []
        self.cells: Counter[tuple[int, int]] = Counter()
        used = set()
        for row in bundle.assessments:
            if row.status in ("PASS", "NOT_APPLICABLE"):
                continue
            key = identifier(row)
            if key in used:
                raise ValueError("Duplicate risk identifier")
            used.add(key)
            decision = review.decisions.get(key, Decision())
            possible = eligible(row)
            if not possible and key in review.decisions:
                raise ValueError("Evidence requires review")
            if bundle.redaction != "none":
                decision = decision.model_copy(
                    update={
                        "owner": MASK if decision.owner else None,
                        "target": None,
                        "notes": MASK if decision.notes else None,
                        "rationale": MASK if decision.rationale else None,
                    }
                )
            score = None
            if decision.likelihood and decision.impact:
                score = decision.likelihood * decision.impact
                self.cells[decision.likelihood, decision.impact] += 1
            self.items.append(
                Risk(
                    id=key,
                    row=row,
                    decision=decision,
                    score=score,
                    severity=self.method.classify(score) if score else "unscored",
                    validation=decision.validation
                    if score
                    else "awaiting"
                    if possible
                    else "evidence",
                    confidence=decision.confidence
                    or (
                        "limited"
                        if not possible
                        else "qualified"
                        if row.limitations or row.status == "PARTIAL"
                        else "observed"
                    ),
                )
            )
        if review.decisions.keys() - used:
            raise ValueError("Unknown risk identifier")
        self.items.sort(
            key=lambda x: (x.validation == "evidence", -(x.score or 0), x.id)
        )
        self.counts = Counter(x.severity for x in self.items)
        self.states = Counter(x.validation for x in self.items)
        self.scored = self.states["validated"] + self.states["provisional"]
