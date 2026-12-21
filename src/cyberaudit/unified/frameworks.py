"""Extend the existing catalog and private revision ledger with evidence rules."""

from collections import defaultdict
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator

from cyberaudit.compliance import (
    Ledger,
    Verification,
    load_catalog,
    owner_state,
    read_json,
    verify,
)
from cyberaudit.evidence.integrity import digest, local
from cyberaudit.integrations.dependency import BASELINE
from cyberaudit.models import Record

from . import annex
from .models import Dataset, Hash, Link, Observation, Version


class Proposal(Record):
    id: str = Field(pattern=r"^HK[0-9]{2}$")
    control: str = Field(pattern=r"^[0-9]+$")
    ref: str = Field(pattern=r"^8\.[0-9]+$")
    page: int = Field(ge=1, le=102)
    rationale: str
    applicability: str
    limits: str
    relevance: Literal["supporting"] = "supporting"
    provider: Literal["hardeningkitty"] = "hardeningkitty"
    version: Literal["0.9.4"] = "0.9.4"
    baseline: Hash = BASELINE
    target: Literal["1"] = "1"


def proposals() -> tuple[Proposal, ...]:
    apps = [
        ("HK01", "4407", "Excel"),
        ("HK02", "4411", "PowerPoint"),
        ("HK03", "4415", "Word"),
    ]
    malware = [
        Proposal(
            id=key,
            control=control,
            ref="8.7",
            page=69,
            rationale=f"The {app} policy limits execution of macros from internet-origin files, one route for untrusted code.",
            applicability=f"Managed {app} 16.0 in the assessed Windows profile.",
            limits="One policy setting cannot establish effective enforcement, user awareness or malware coverage.",
        )
        for key, control, app in apps
    ]
    return (
        *malware,
        Proposal(
            id="HK04",
            control="4407",
            ref="8.9",
            page=74,
            rationale="Compare the Excel internet macro policy to the approved workstation configuration.",
            applicability="Excel 16.0 profiles governed by a documented security baseline.",
            limits="One setting cannot establish a configuration inventory, change history or periodic review.",
        ),
        Proposal(
            id="HK05",
            control="4300",
            ref="8.15",
            page=79,
            rationale="The script block logging setting is evidence about the configuration of one event source.",
            applicability="Windows PowerShell in the assessed user context where script logging is authorized.",
            limits="Does not demonstrate actual event delivery, retention, protection or analysis.",
        ),
    )


class ISOEntry(Record):
    """Optional, locally authored metadata only. Never convert ANCS numbering."""

    id: str = Field(pattern=r"^ISO[0-9]{3}$")
    ref: str = Field(pattern=r"^A\.[5-8]\.[1-9][0-9]?$")
    page: int = Field(strict=True, ge=1)
    provider: Literal["native", "hardeningkitty"]
    control: str
    version: Version
    baseline: Hash | None = None
    relevance: Literal["supporting", "direct"]
    rationale: str = Field(max_length=320)
    limits: str = Field(max_length=320)
    applicability: str = Field(max_length=240)


class ISOCatalog(Record):
    edition: Literal["ISO/IEC 27001:2022 Annex A"]
    sha256: Hash
    entries: tuple[ISOEntry, ...] = Field(max_length=500)

    @model_validator(mode="after")
    def unique_entries(self) -> Self:
        if (
            len({e.id for e in self.entries}) != len(self.entries)
            or len(
                {
                    (e.provider, e.version, e.control, e.baseline, e.ref)
                    for e in self.entries
                }
            )
            != len(self.entries)
            or any(
                (e.provider == "native") != (e.baseline is None) for e in self.entries
            )
        ):
            raise ValueError("Invalid ISO links")
        return self


class Selector(Record):
    versions: tuple[Version, ...] = ()
    provider: Literal["native", "hardeningkitty"]
    control: str
    version: str | None = None
    baseline: Hash | None = None
    target: str | None = None

    def matches(self, b: Dataset, r: Observation) -> bool:
        return (
            self.provider == r.provider
            and self.control == r.control
            and (not self.versions or r.version in self.versions)
            and (not self.version or self.version == r.version)
            and (not self.baseline or self.baseline == b.baseline)
            and (not self.target or self.target == r.expected)
        )


class Rule(Selector):
    link: Link


def annex_rules(
    ledger: Ledger, states: dict[str, Verification], *, desktop: bool = False
) -> list[Rule]:
    rules: list[Rule] = []
    for ref, (page, en, fr) in annex.CONTROLS.items():
        states[ref] = owner_state(
            ledger, ref, [annex.EDITION, annex.SOURCE, ref, page, en, fr], True
        )

    def add(
        key: str,
        ref: str,
        rule: Selector,
        reason: str,
        limits: str,
        applies: str,
        french: tuple[str, str, str],
    ) -> None:
        page, en, fr = annex.CONTROLS[ref]
        parent = states[ref]
        revision: list[object] = [
            parent.revision,
            key,
            rule.model_dump(),
            reason,
            limits,
            applies,
            french,
            "supporting",
        ]
        decision_key = key + "@1.0.0" if desktop and rule.provider == "native" else key
        state = states[decision_key] = owner_state(
            ledger, decision_key, revision, parent.verified
        )
        link = Link(
            id=key,
            framework="ISO",
            ref=ref,
            pages=str(page),
            summary=(en, fr),
            french=french,
            rationale=reason,
            limits=limits,
            applicability=applies,
            relevance="supporting",
            verified=state.verified,
            revision=state.revision,
        )
        rules.append(Rule(**rule.model_dump(), link=link))

    for key, control, ref, reason, raison, limits, limites in annex.WINDOWS:
        add(
            key,
            ref,
            Selector(
                provider="native",
                control=control,
                versions=("1.0.0",) if desktop else annex.NATIVE,
            ),
            reason,
            limits,
            "Windows · " + control,
            (raison, limites, "Windows · " + control),
        )
    for p in proposals():
        key, ref = annex.OFFICE[p.id]
        add(
            key,
            ref,
            Selector(
                provider=p.provider,
                control=p.control,
                version=p.version,
                baseline=p.baseline,
                target=p.target,
            ),
            p.rationale,
            p.limits,
            p.applicability,
            annex.french(p.id),
        )
    return rules


def inventory(
    root: Path | None, *, desktop: bool = False
) -> tuple[list[Rule], dict[str, Verification]]:
    if root is not None:
        local(root)
        for rel in (
            "ancs/ANCS_Referentiel_Audit_v3.1.pdf",
            "review/decisions.json",
            "review/extensions.json",
            "iso/catalog.json",
            "iso/ISO27001-2022.pdf",
        ):
            local(root / rel)
    kb = load_catalog()
    states = verify(kb, root)
    controls = {c.reference: c for c in kb.controls}
    rules = []
    for m in kb.mappings:
        c = controls[m.reference]
        state = states[m.id]
        rules.append(
            Rule(
                provider="native",
                control=m.check_id,
                link=Link(
                    id=m.id,
                    framework="ANCS",
                    ref=m.reference,
                    pages=f"{c.first_page}-{c.last_page}"
                    if c.first_page != c.last_page
                    else str(c.first_page),
                    verified=state.verified,
                    revision=state.revision,
                    rationale=m.rationale,
                    limits=m.limitations,
                    applicability="Windows · " + m.check_id,
                    relevance=m.relevance,
                ),
            )
        )
    ledger = Ledger()
    if root and (root / "review/extensions.json").is_file():
        ledger = Ledger.model_validate(read_json(root / "review/extensions.json"))
    if root:
        pdf = root / "ancs/ANCS_Referentiel_Audit_v3.1.pdf"
        matched = pdf.is_file() and digest(pdf).sha256 == kb.source.sha256
    else:
        matched = False
    extra = {}
    extra["8.15"] = owner_state(
        ledger, "8.15", [kb.source.model_dump(), "8.15", 79, "Logging"], matched
    )
    for p in proposals():
        parent = states[p.ref] if p.ref in states else extra[p.ref]
        summary = {
            "8.7": (
                "Review malware prevention.",
                "Examiner la prévention des logiciels malveillants.",
            ),
            "8.9": (
                "Review configuration oversight.",
                "Examiner le suivi des configurations.",
            ),
            "8.15": ("Review event handling.", "Examiner la gestion des journaux."),
        }[p.ref]
        french = annex.french(p.id)
        state = owner_state(
            ledger,
            p.id,
            [kb.source.model_dump(), p.model_dump(), parent.revision, summary, french],
            matched and parent.verified,
        )
        extra[p.id] = state
        rules.append(
            Rule(
                provider=p.provider,
                control=p.control,
                version=p.version,
                baseline=p.baseline,
                target=p.target,
                link=Link(
                    id=p.id,
                    summary=summary,
                    french=french,
                    framework="ANCS",
                    ref=p.ref,
                    pages=str(p.page),
                    verified=state.verified,
                    revision=state.revision,
                    rationale=p.rationale,
                    limits=p.limits,
                    applicability=p.applicability,
                    relevance=p.relevance,
                ),
            )
        )
    if root and (root / "iso/catalog.json").is_file():
        iso = ISOCatalog.model_validate(read_json(root / "iso/catalog.json"))
        source = root / "iso/ISO27001-2022.pdf"
        if source.is_file() and digest(source).sha256 == iso.sha256:
            for entry in iso.entries:
                key = entry.ref
                parent = owner_state(ledger, key, [iso.edition, iso.sha256, key], True)
                extra[key] = parent
                state = owner_state(
                    ledger,
                    entry.id,
                    [iso.edition, iso.sha256, entry.model_dump(), parent.revision],
                    parent.verified,
                )
                extra[entry.id] = state
                rules.append(
                    Rule(
                        provider=entry.provider,
                        control=entry.control,
                        version=entry.version,
                        baseline=entry.baseline,
                        link=Link(
                            id=entry.id,
                            framework="ISO",
                            ref=key,
                            pages=str(entry.page),
                            verified=state.verified,
                            revision=state.revision,
                            rationale=entry.rationale,
                            limits=entry.limits,
                            applicability=entry.applicability,
                            relevance=entry.relevance,
                        ),
                    )
                )
    elif root:
        source = root / "iso/ISO27001-2022.pdf"
        if source.is_file() and digest(source).sha256 == annex.SOURCE:
            rules.extend(annex_rules(ledger, extra, desktop=desktop))
    return rules, states | extra


def map_session(bundle: Dataset, rules: list[Rule]) -> Dataset:
    lookup: dict[tuple[str, str], list[Rule]] = defaultdict(list)
    for rule in rules:
        lookup[rule.provider, rule.control].append(rule)
    rows = []
    for r in bundle.rows:
        links = tuple(
            rule.link
            for rule in lookup[r.provider, r.control]
            if rule.matches(bundle, r)
        )
        rows.append(r.model_copy(update={"links": links}))
    return bundle.model_copy(update={"rows": tuple(rows)})
