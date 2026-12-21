from datetime import timedelta
from typing import Annotated, ClassVar, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, StrictBool, model_validator

from cyberaudit.evidence.integrity import Frozen
from cyberaudit.models import Status

Hash = Annotated[str, Field(pattern="^[0-9a-f]{64}$")]
Version = Annotated[
    str, Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+(\.dev[0-9]+)?$", max_length=24)
]


class Binding(Frozen):
    asset: UUID
    session: UUID
    profile: UUID
    start: AwareDatetime
    end: AwareDatetime
    sha256: Hash
    simulated: StrictBool
    version: Version


class Native(Binding):
    scope: Literal["windows-device"]


class External(Binding):
    scope: Literal["windows-user"]
    mode: Literal["Audit"]
    baseline: Hash
    language_warning: StrictBool
    records: int = Field(strict=True, ge=1, le=5000)
    encoding: Literal["auto", "cp1252"] = "auto"


class Scope(Frozen):
    """Owner-attested collection record pinned separately from the evidence."""

    native: Native
    hardeningkitty: External
    start: AwareDatetime
    end: AwareDatetime
    authorized: StrictBool

    @model_validator(mode="after")
    def compatible(self) -> Self:
        a, b = self.native, self.hardeningkitty
        if not self.authorized or not timedelta(0) < self.end - self.start <= timedelta(
            hours=24
        ):
            raise ValueError("Invalid authorization or window")
        if (a.asset, a.session, a.profile, a.simulated) != (
            b.asset,
            b.session,
            b.profile,
            b.simulated,
        ):
            raise ValueError("Different assets, profiles, sessions or simulation modes")
        if len({a.asset, a.session, a.profile, UUID(int=0)}) != 4:
            raise ValueError("Missing or reused identity")
        for binding in (a, b):
            if not self.start <= binding.start <= binding.end <= self.end:
                raise ValueError("Collection outside authorized interval")
        if b.version != "0.9.4" or "0" * 64 in {a.sha256, b.sha256, b.baseline}:
            raise ValueError("Unsupported or missing provenance")
        return self


class Link(Frozen):
    summary: tuple[str, str] | None = None
    french: tuple[str, str, str] | None = None
    id: str
    framework: Literal["ANCS", "ISO"]
    ref: str
    pages: str
    verified: bool
    rationale: str
    limits: str
    applicability: str
    relevance: str
    revision: Hash
    conclusion: Literal["MANUAL_REVIEW"] = "MANUAL_REVIEW"


class Observation(Frozen):
    uid: str
    provider: Literal["native", "hardeningkitty"]
    version: str
    control: str
    asset: str
    session: str
    profile: str
    scope: str
    collected: AwareDatetime
    time_basis: Literal["observation", "collection-end"]
    domain: str
    name: str
    verdict: str
    normalized: str
    severity: str = ""
    status: Status
    expected: str
    observed: str
    source: Hash
    recommendation: str = ""
    limitations: tuple[str, ...] = ()
    duplicate_of: str = ""
    conflict: str = ""
    overlap: str = ""
    links: tuple[Link, ...] = ()
    priority: bool = False

    @property
    def missing_observation(self) -> bool:
        return self.observed.strip().casefold() in (
            "",
            "-nodata-",
            "n/a",
            "unknown",
            "null",
            "none",
            "missing",
            "not available",
            "unavailable",
        )


class Dataset(Frozen):
    providers: ClassVar[frozenset[str]] = frozenset({"native", "hardeningkitty"})
    schema_version: Literal["windows-1"] = "windows-1"
    session: str
    asset: str
    profile: str
    start: AwareDatetime
    end: AwareDatetime
    simulated: bool
    language_warning: bool
    baseline: Hash
    adapter: str
    redaction: str
    fingerprints: dict[str, Hash]
    rows: tuple[Observation, ...] = Field(min_length=2)

    @model_validator(mode="after")
    def consistent(self) -> Self:
        seen: dict[str, Observation] = {}
        if {r.provider for r in self.rows} != self.providers:
            raise ValueError("Two providers required")
        for row in self.rows:
            if (
                row.uid in seen
                or not row.uid.startswith(f"{self.session}:{row.provider}:")
                or (row.asset, row.profile, row.session)
                != (self.asset, self.profile, self.session)
                or not self.start <= row.collected <= self.end
                or row.source != self.fingerprints.get(row.provider)
                or row.conflict
                and (row.status != Status.MANUAL_REVIEW or row.priority)
            ):
                raise ValueError("Inconsistent session observation")
            if row.duplicate_of:
                target = seen.get(row.duplicate_of)
                if (
                    not target
                    or target.duplicate_of
                    or row
                    != target.model_copy(
                        update={"uid": row.uid, "duplicate_of": row.duplicate_of}
                    )
                ):
                    raise ValueError("Unconfirmed duplicate")
            seen[row.uid] = row
        for row in self.rows:
            if row.conflict:
                primary = seen.get(row.conflict)
                if (
                    not primary
                    or primary.conflict != primary.uid
                    or primary.duplicate_of
                    or (
                        primary.provider,
                        primary.control,
                        primary.domain,
                        primary.name,
                        primary.expected,
                    )
                    != (row.provider, row.control, row.domain, row.name, row.expected)
                ):
                    raise ValueError("Invalid conflict group")
        return self

    @property
    def counted(self) -> tuple[Observation, ...]:
        return tuple(r for r in self.rows if not r.duplicate_of)

    @property
    def assessments(self) -> tuple[Observation, ...]:
        """Each conflict contributes one manual review, never a winning verdict."""
        return tuple(r for r in self.counted if not r.conflict or r.conflict == r.uid)
