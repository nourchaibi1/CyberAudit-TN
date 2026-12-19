"""Initial data contracts for audit documentation."""

from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from cyberaudit.core.platform import Environment


class Status(StrEnum):
    """Assessment outcomes, separate from diagnostic exit codes."""

    PASS = "PASS"
    FAIL = "FAIL"
    PARTIAL = "PARTIAL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_ASSESSED = "NOT_ASSESSED"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    INSUFFICIENT_PERMISSIONS = "INSUFFICIENT_PERMISSIONS"
    ERROR = "ERROR"


class Record(BaseModel):
    """Reject unexpected properties and empty labels."""

    model_config = ConfigDict(
        extra="forbid", frozen=True, str_strip_whitespace=True, str_min_length=1
    )


class Audit(Record):
    """Session metadata with explicit data provenance."""

    id: UUID = Field(default_factory=uuid4)
    started_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    environment: Environment
    simulated: bool = Field(strict=True)

    @field_validator("started_at")
    @classmethod
    def normalize(cls, value: datetime) -> datetime:
        """Store timestamps in UTC."""
        return value.astimezone(UTC)


class Evidence(Record):
    """Evidence reference only. Storage is outside Phase 1."""

    id: UUID
    audit_id: UUID
    check_id: str
    sha256: str = Field(pattern="^[a-f0-9]{64}$")


class Finding(Record):
    """Minimal assessment reference."""

    check_id: str
    status: Status
    evidence_ids: tuple[UUID, ...] = ()


class Control(Record):
    """Draft manual control descriptor."""

    id: str
    framework: str
    description: str
    manual_review: str
