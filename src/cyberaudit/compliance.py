"""Offline ANCS evidence mapping. No host queries or regulatory decisions."""

import hashlib
import json
import os
import re
from collections import Counter
from datetime import datetime
from importlib.resources import files
from pathlib import Path
from typing import Literal, Self
from uuid import UUID

import typer
from pydantic import AwareDatetime, Field, StrictInt, model_validator
from rich.console import Console
from rich.table import Table

from cyberaudit.checks import REGISTRY, CheckResult
from cyberaudit.models import Audit, Finding, Record, Status
from cyberaudit.review import unique

compliance = typer.Typer(help="Review ANCS links to saved Windows results offline.")


class NativeReport(Record):
    """Runtime diagnostics plus native configuration checks."""

    scope: Literal["runtime_and_native"] = "runtime_and_native"
    session: Audit
    runtime: tuple[Finding, Finding]
    native: tuple[CheckResult, ...]
    summary: dict[str, StrictInt]
    limitation: Literal[
        "Technical evidence only. No regulatory compliance determination."
    ] = "Technical evidence only. No regulatory compliance determination."


class Source(Record):
    """Metadata of the supplied edition only."""

    title: str
    framework: Literal["ANCS"]
    version: Literal["3.1"]
    date: Literal["2023-09-18"]
    column: Literal["Réf ISO 27002"]
    sha256: str = Field(pattern="^[a-f0-9]{64}$")


class Control(Record):
    """Printed reference in the ANCS framework."""

    reference: str = Field(pattern=r"^[58]\.[0-9]+$")
    subject: str
    first_page: StrictInt = Field(ge=1)
    last_page: StrictInt = Field(le=102)
    verified: Literal[False] = False


class Mapping(Record):
    """Proposed evidence link. Approval cannot be embedded in the catalog."""

    id: str = Field(pattern="^M[0-9]{2}$")
    check_id: str
    reference: str
    relevance: Literal["direct", "supporting"]
    rationale: str
    limitations: str
    verified: Literal[False] = False


class Catalog(Record):
    """Validated control and mapping relationships."""

    source: Source
    controls: tuple[Control, ...] = Field(min_length=1)
    mappings: tuple[Mapping, ...] = Field(min_length=10, max_length=15)

    @model_validator(mode="after")
    def validate_links(self) -> Self:
        refs = {c.reference for c in self.controls}
        if len(refs) != len(self.controls) or any(
            c.first_page > c.last_page for c in self.controls
        ):
            raise ValueError("Invalid control")
        if len({m.id for m in self.mappings}) != len(self.mappings) or len(
            {(m.check_id, m.reference) for m in self.mappings}
        ) != len(self.mappings):
            raise ValueError("Duplicate mapping")
        if any(
            m.reference not in refs or m.check_id not in REGISTRY for m in self.mappings
        ):
            raise ValueError("Unknown reference")
        return self


class Decision(Record):
    """Private owner decision bound to one revision."""

    decision: Literal["approve", "revoke"]
    revision: str = Field(pattern="^[a-f0-9]{64}$")
    note: str
    decided_at: AwareDatetime


class Ledger(Record):
    """Implementation permission and verification are independent."""

    implementation_approved: tuple[str, ...] = ()
    verification: dict[str, Decision] = Field(default_factory=dict)


class Verification(Record):
    """Current review state independent of technical observations."""

    revision: str
    verified: bool


class LinkResult(Record):
    """Technical status with no inferred control outcome."""

    mapping_id: str
    check_id: str
    reference: str
    technical_status: Status
    recorded: bool
    collected_at: datetime | None
    control_assessment: Literal["MANUAL_REVIEW"] = "MANUAL_REVIEW"


class Report(Record):
    """Export contains no raw observations or reviewer notes."""

    session_id: UUID
    simulated: bool
    catalog: Catalog
    verification: dict[str, Verification]
    results: tuple[LinkResult, ...]
    independent_iso: Literal["pending"] = "pending"


def read_json(path: Path) -> object:
    """Bound file reads and reject duplicate JSON keys."""
    if not path.is_file() or path.suffix.lower() != ".json":
        raise ValueError
    with path.open("rb") as stream:
        content = stream.read(2_000_001)
    if len(content) > 2_000_000:
        raise ValueError
    return json.loads(content.decode("utf-8-sig"), object_pairs_hook=unique)


def load_catalog() -> Catalog:
    """Read only the bundled public metadata."""
    data = files("cyberaudit").joinpath("ancs.json").read_text(encoding="utf-8")
    return Catalog.model_validate(json.loads(data, object_pairs_hook=unique))


def owner_state(
    ledger: Ledger, key: str, payload: list[object], eligible: bool
) -> Verification:
    """Bind a decision to a source, definition and its dependencies."""
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    approval = ledger.verification.get(key)
    ok = (
        eligible
        and approval is not None
        and approval.decision == "approve"
        and approval.revision == digest
    )
    return Verification(revision=digest, verified=ok)


def verify(kb: Catalog, root: Path | None) -> dict[str, Verification]:
    """Only explicit local source directories can supply owner decisions."""
    ledger = Ledger()
    matched = False
    if root is not None:
        pdf = root / "ancs" / "ANCS_Referentiel_Audit_v3.1.pdf"
        decisions = root / "review" / "decisions.json"
        if any(
            not p.resolve().is_relative_to(root.resolve()) for p in (pdf, decisions)
        ):
            raise ValueError
        if decisions.is_file():
            ledger = Ledger.model_validate(read_json(decisions))
        if pdf.is_file():
            with pdf.open("rb") as stream:
                matched = (
                    hashlib.file_digest(stream, "sha256").hexdigest()
                    == kb.source.sha256
                )
    states: dict[str, Verification] = {}

    def record(
        key: str, item: Record, dependency: str = "", eligible: bool = True
    ) -> None:
        payload: list[object] = [
            kb.source.model_dump(),
            item.model_dump(exclude={"verified"}),
            dependency,
        ]
        states[key] = owner_state(ledger, key, payload, matched and eligible)

    for control in kb.controls:
        record(control.reference, control)
    # Invalidate links conservatively when the Windows definitions change.
    definitions = (
        files("cyberaudit").joinpath("checks/windows.py").read_text(encoding="utf-8")
    )
    check_revision = hashlib.sha256(definitions.encode()).hexdigest()
    for link in kb.mappings:
        parent = states[link.reference]
        check = REGISTRY[link.check_id]
        record(
            link.id,
            link,
            parent.revision + check_revision + check.expected,
            parent.verified,
        )
    if ledger.verification.keys() - states.keys() or set(
        ledger.implementation_approved
    ) - {m.id for m in kb.mappings}:
        raise ValueError
    return states


def map_results(data: object, kb: Catalog, states: dict[str, Verification]) -> Report:
    """Map one existing Windows export and flag missing observations."""
    audit = NativeReport.model_validate(data)
    rows = {x.check_id: x for x in audit.native}
    if (
        audit.session.environment.system != "Windows"
        or len(rows) != len(audit.native)
        or rows.keys() - REGISTRY.keys()
    ):
        raise ValueError
    if (
        "scope" not in audit.model_fields_set
        or not {"id", "started_at"} <= audit.session.model_fields_set
        or any("collected_at" not in x.model_fields_set for x in audit.native)
    ):
        raise ValueError
    if audit.summary != dict(Counter(x.status.value for x in audit.native)):
        raise ValueError
    links = []
    for link in kb.mappings:
        row = rows.get(link.check_id)
        links.append(
            LinkResult(
                mapping_id=link.id,
                check_id=link.check_id,
                reference=link.reference,
                technical_status=row.status if row else Status.NOT_ASSESSED,
                recorded=row is not None,
                collected_at=row.collected_at if row else None,
            )
        )
    return Report(
        session_id=audit.session.id,
        simulated=audit.session.simulated,
        catalog=kb,
        verification=states,
        results=tuple(links),
    )


def context(root: Path | None) -> tuple[Catalog, dict[str, Verification]]:
    """Load and summarize the review inventory."""
    try:
        kb = load_catalog()
        states = verify(kb, root)
    except (ValueError, OSError, RecursionError):
        raise typer.BadParameter(
            "Check the ANCS catalog and private decision file."
        ) from None
    for label, keys in [
        ("Controls", [c.reference for c in kb.controls]),
        ("Mappings", [m.id for m in kb.mappings]),
    ]:
        n = sum(states[k].verified for k in keys)
        typer.echo(f"{label}: {n} verified, {len(keys) - n} draft")
    typer.echo("Independent ISO mappings pending. No compliance determination.")
    return kb, states


@compliance.command("list")
def list_controls(
    sources: Path | None = typer.Option(
        None, "--sources", exists=True, file_okay=False
    ),
) -> None:
    """List ANCS controls and page ranges."""
    kb, states = context(sources)
    table = Table("Ref", "Subject", "Pages", "Review", title="ANCS 3.1")
    for c in kb.controls:
        pages = (
            str(c.first_page)
            if c.first_page == c.last_page
            else f"{c.first_page}-{c.last_page}"
        )
        table.add_row(
            c.reference,
            c.subject,
            pages,
            "Verified" if states[c.reference].verified else "Draft",
        )
    Console().print(table)


@compliance.command("map")
def map_file(
    path: Path = typer.Option(..., "--input"),
    output: Path | None = typer.Option(None, "--output"),
    sources: Path | None = typer.Option(
        None, "--sources", exists=True, file_okay=False
    ),
) -> None:
    """Map a saved Windows native JSON export. Optionally write a new file."""
    kb, states = context(sources)
    try:
        report = map_results(read_json(path), kb, states)
    except (ValueError, OSError, RecursionError):
        raise typer.BadParameter(
            "Expected a Windows native JSON export with unique checks and matching summary."
        ) from None
    table = Table(
        "Link",
        "Check",
        "Ref",
        "Technical status",
        "Link review",
        title="SIMULATED" if report.simulated else "Reported Windows results",
    )
    for item in report.results:
        table.add_row(
            item.mapping_id,
            item.check_id,
            item.reference,
            item.technical_status.value if item.recorded else "NOT_ASSESSED (missing)",
            "Verified" if states[item.mapping_id].verified else "Draft",
        )
    Console().print(table)
    typer.echo("All controls require manual review.")
    if output:
        if output.parent != Path(".") or not re.fullmatch(
            r"[A-Za-z0-9_-]+\.json", output.name
        ):
            raise typer.BadParameter("Use a local JSON filename.")
        try:
            with open(
                output, "x", encoding="utf-8", opener=lambda p, f: os.open(p, f, 0o600)
            ) as f:
                f.write(report.model_dump_json(indent=2))
        except OSError:
            raise typer.BadParameter("Choose a new writable filename.") from None
        typer.echo(f"Saved {output.name}")
