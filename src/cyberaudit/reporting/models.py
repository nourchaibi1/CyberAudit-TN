"""Normalize saved observations into one immutable bilingual reporting snapshot."""

from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool

from cyberaudit.compliance import (
    LinkResult,
    NativeReport,
    Report,
    Verification,
    load_catalog,
    map_results,
)
from cyberaudit.evidence.integrity import Fingerprint, json_source
from cyberaudit.evidence.redaction import Policy, sanitize
from cyberaudit.models import Status

ANCS_URL = "https://www.ancs.tn/sites/default/files/2024-04/Referentiel_Audit%203.1.pdf"


class SavedLink(LinkResult):
    recorded: StrictBool
    control_assessment: Literal["MANUAL_REVIEW"]


class SavedState(Verification):
    verified: StrictBool
    revision: str = Field(pattern="^[a-f0-9]{64}$")


class SavedReport(Report):
    """Require explicit provenance and manual disposition even on old files."""

    simulated: StrictBool
    independent_iso: Literal["pending"]


class Snapshot(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Reference(Snapshot):
    id: str
    ref: str
    pages: str
    verified: bool
    source_verified: bool

    @property
    def url(self) -> str:
        """Open the first printed page of this reference in the public edition."""
        return f"{ANCS_URL}#page={self.pages.split('–')[0]}"


class Check(Snapshot):
    id: str
    status: Status
    category: str
    recorded: bool
    collected: str
    expected: str | None = None
    observed: str | None = None
    links: tuple[Reference, ...]


class Review(Snapshot):
    mapping_digest: Fingerprint
    audit_digest: Fingerprint | None
    compared: bool = False
    redaction: Literal["strict", "targeted", "off"]
    session: str
    simulated: bool
    generated: str
    assessment: str
    environment: str
    checks: tuple[Check, ...]
    references: tuple[Reference, ...]
    controls: int
    confirmed: int
    source: str
    findings: int
    mapped: int
    verified: int
    counts: dict[Status, int]
    categories: dict[str, dict[Status, int]]
    missing: int

    @property
    def priority(self) -> tuple[Check, ...]:
        """Group existing gaps by technical outcome without assigning risk."""
        return tuple(
            c
            for status in (Status.FAIL, Status.PARTIAL)
            for c in self.checks
            if c.status == status
        )


def stamp(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


GROUPS = {
    "endpoint": {"win-defender", "win-bitlocker", "win-updates"},
    "access": {
        "win-uac",
        "win-local-admins",
        "win-password-policy",
        "win-lockout-policy",
    },
    "network": {"win-firewall", "win-rdp", "win-smb1"},
}


def snapshot(
    path: Path, audit_path: Path | None = None, policy: Policy | None = None
) -> Review:
    """Reject inconsistent or mixed sessions and never read implicit companion files."""
    return from_mapping(*json_source(path), audit_path, policy)


def from_mapping(
    raw: object,
    mapping_digest: Fingerprint,
    audit_path: Path | None = None,
    policy: Policy | None = None,
) -> Review:
    """Build a snapshot from the exact JSON bytes fingerprinted by json_source."""
    audit_digest = None
    report = SavedReport.model_validate(raw)
    assert isinstance(raw, dict)
    for state in raw["verification"].values():
        SavedState.model_validate(state)
    for item in raw["results"]:
        SavedLink.model_validate(item)
    kb = load_catalog()
    controls = {c.reference: c for c in kb.controls}
    ids = {m.id for m in kb.mappings}
    states = report.verification
    results = {x.mapping_id: x for x in report.results}
    if (
        report.catalog != kb
        or set(states) != ids | controls.keys()
        or results.keys() != ids
        or len(results) != len(report.results)
    ):
        raise ValueError("Inconsistent catalog")
    observations = {}
    environment = "Windows"
    assessment = ""
    if audit_path:
        data, audit_digest = json_source(audit_path)
        audit = sanitize(data, policy) if policy else NativeReport.model_validate(data)
        mapped = map_results(data, kb, states)
        if (
            mapped.session_id != report.session_id
            or mapped.simulated != report.simulated
            or any(r != results[r.mapping_id] for r in mapped.results)
        ):
            raise ValueError("Session mismatch")
        observations = {x.check_id: x for x in audit.native}
        env = audit.session.environment
        environment = f"Windows {env.release} / {env.architecture}"
        if len(environment) > 60 or not environment.isprintable():
            raise ValueError("Invalid environment label")
        assessment = stamp(audit.session.started_at)
    checks: dict[str, Check] = {}
    refs = []
    dates = []
    for m in kb.mappings:
        x = results[m.id]
        c = controls[m.reference]
        if (
            x.reference != m.reference
            or x.check_id != m.check_id
            or (states[m.id].verified and not states[m.reference].verified)
        ):
            raise ValueError("Inconsistent link")
        if x.recorded != (x.collected_at is not None) or (
            not x.recorded and x.technical_status != Status.NOT_ASSESSED
        ):
            raise ValueError("Missing result")
        if x.collected_at:
            if x.collected_at.tzinfo is None:
                raise ValueError("Missing time zone")
            dates.append(x.collected_at)
        pages = (
            str(c.first_page)
            if c.first_page == c.last_page
            else f"{c.first_page}–{c.last_page}"
        )
        ref = Reference(
            id=m.id,
            ref=m.reference,
            pages=pages,
            verified=states[m.id].verified,
            source_verified=states[m.reference].verified,
        )
        refs.append(ref)
        previous = checks.get(x.check_id)
        collected = stamp(x.collected_at) if x.collected_at else ""
        if previous and (previous.status, previous.recorded, previous.collected) != (
            x.technical_status,
            x.recorded,
            collected,
        ):
            raise ValueError("Conflicting observations")
        obs = observations.get(x.check_id)
        checks[x.check_id] = Check(
            id=x.check_id,
            status=x.technical_status,
            category=next(k for k, v in GROUPS.items() if x.check_id in v),
            recorded=x.recorded,
            collected=collected,
            expected=obs.expected if obs else None,
            observed=obs.observed if obs else None,
            links=(previous.links if previous else ()) + (ref,),
        )
    if not assessment and dates:
        assessment = stamp(min(dates))
    rows = tuple(checks.values())
    counts = Counter(r.status for r in rows)
    return Review(
        mapping_digest=mapping_digest,
        audit_digest=audit_digest,
        redaction=policy.mode if policy else "off",
        session=str(report.session_id),
        generated=stamp(datetime.now(UTC)),
        assessment=assessment,
        environment=environment,
        simulated=report.simulated,
        checks=rows,
        references=tuple(refs),
        source=f"{kb.source.title} • ANCS v{kb.source.version} • {kb.source.date}",
        controls=len(controls),
        confirmed=sum(states[k].verified for k in controls),
        findings=counts[Status.FAIL] + counts[Status.PARTIAL],
        verified=sum(r.verified for r in refs),
        mapped=sum(r.recorded for r in rows),
        missing=sum(r.observed is None for r in rows),
        counts=dict(counts),
        categories={
            key: dict(Counter(r.status for r in rows if r.category == key))
            for key in GROUPS
        },
    )
