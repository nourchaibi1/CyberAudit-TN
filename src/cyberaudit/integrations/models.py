from typing import Literal
from uuid import UUID

from pydantic import Field

from cyberaudit.evidence.integrity import Fingerprint, Frozen


class Finding(Frozen):
    finding_id: str
    provider: str
    record: int
    control: str
    category: str
    name: str
    status: Literal["pass", "fail", "unknown", "error", "na", "review"]
    default_used: bool = False
    original_status: str
    expected: str
    observed: str
    severity: str
    priority: bool
    recommendation: str
    collected: str
    baseline: str
    original: dict[str, str]
    limitations: tuple[str, ...]
    duplicate_of: str = ""
    review: str = ""


class Assessment(Frozen):
    import_id: UUID
    schema_version: Literal["import-1"]
    provider: str
    adapter_version: str
    source: Fingerprint
    encoding: str
    simulated: bool
    language_warning: bool = False
    redaction: Literal["none", "strict", "targeted"]
    findings: tuple[Finding, ...] = Field(min_length=1, max_length=5000)
