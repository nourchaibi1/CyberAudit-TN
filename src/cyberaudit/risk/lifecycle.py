"""Auditor-entered risk scenarios. Only current scores feed the project matrix."""

from datetime import date
from typing import Literal, Self

from pydantic import Field, model_validator

from cyberaudit.evidence.integrity import Frozen

from .engine import Decision, Dimension, Text


class Estimate(Frozen):
    likelihood: Dimension
    impact: Dimension
    basis: Text

    @property
    def score(self) -> int:
        return self.likelihood * self.impact


class Lifecycle(Frozen):
    context: Text | None = None
    criteria: Text | None = None
    information: Text | None = None
    criticality: Literal["unknown", "low", "medium", "high", "critical"] = "unknown"
    asset: Text | None = None
    observation: Text | None = None
    threat: Text | None = None
    weakness: Text | None = None
    controls: Text | None = None
    consequences: Text | None = None
    evaluation: Text | None = None
    plan: Text | None = None
    initial: Estimate | None = None
    forecast: Estimate | None = None
    reassessed: Estimate | None = None
    evidence: list[Text] = Field(default_factory=list, max_length=100)
    verifier: Text | None = None
    verified_on: date | None = None
    approval: Literal["pending", "approved", "rejected", "accepted"] = "pending"
    approver: Text | None = None
    decided_on: date | None = None
    reason: Text | None = None
    monitoring: Text | None = None
    reviewed: date | None = None
    next_review: date | None = None

    @model_validator(mode="after")
    def chronology(self) -> Self:
        for stamp in (self.verified_on, self.decided_on, self.reviewed):
            if stamp and stamp > date.today():
                raise ValueError("Future event")
        if self.reviewed and self.next_review and self.reviewed >= self.next_review:
            raise ValueError("Review dates out of order")
        if self.observation and not self.asset:
            raise ValueError("Observation needs an asset")
        if self.reassessed or self.verifier or self.verified_on:
            if not (
                self.reassessed and self.verifier and self.verified_on and self.evidence
            ):
                raise ValueError(
                    "Reassessment requires dated verification and evidence"
                )
        if self.approval != "pending" and not (
            self.approver and self.decided_on and self.reason
        ):
            raise ValueError("Document the decision")
        return self

    def check_decision(self, current: Decision) -> None:
        if self.reassessed and (not self.plan or current.treatment == "pending_review"):
            raise ValueError("Identify the treatment verified")
        if self.approval in ("approved", "accepted") and not (
            self.criteria
            and self.evaluation
            and current.owner
            and current.likelihood
            and current.treatment != "pending_review"
            and self.plan
            and self.next_review
        ):
            raise ValueError("Incomplete treatment decision")
        if self.approval == "accepted":
            if current.treatment != "accept" and not self.reassessed:
                raise ValueError("A forecast cannot establish residual acceptance")
            if (
                self.verified_on
                and self.decided_on
                and self.decided_on < self.verified_on
            ):
                raise ValueError("Acceptance precedes verification")
