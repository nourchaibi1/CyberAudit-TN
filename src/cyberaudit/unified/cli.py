"""Compose one validated, explicitly attested session locally."""

from pathlib import Path

import typer
from pydantic import ValidationError

from cyberaudit.evidence.integrity import Fingerprint, build, local, write_new
from cyberaudit.evidence.redaction import Policy

from .assemble import assemble, sanitize
from .frameworks import inventory, map_session
from .presentation import render

unified = typer.Typer(
    help="Validate or assemble a Windows session from local evidence.",
    no_args_is_help=True,
)


@unified.command("validate")
def validate(
    scope: Path = typer.Option(...),
    trusted_sha256: str = typer.Option(...),
    native: Path = typer.Option(...),
    csv: Path = typer.Option(...),
) -> None:
    """Validate a privately attested scope and both original exports."""
    try:
        bundle, _ = assemble(scope, trusted_sha256, native, csv)
        typer.echo(
            f"Compatible: {len(bundle.rows)} rows, {len(bundle.counted)} distinct records, {len(bundle.assessments)} assessments."
        )
    except (OSError, ValueError, RecursionError, OverflowError) as exc:
        fail(exc)


@unified.command("frameworks")
def frameworks(sources: Path | None = None, revisions: bool = False) -> None:
    """List catalog counts and optional decision revisions without owner notes."""
    try:
        rules, states = inventory(sources)
        for framework in ("ANCS", "ISO"):
            links = [r.link for r in rules if r.link.framework == framework]
            n = sum(link.verified for link in links)
            typer.echo(
                f"{framework}: {n} verified, {len(links) - n} draft"
                + (" (pending independent evidence)" if not links else "")
            )
        if revisions:
            for key, state in states.items():
                typer.echo(
                    f"{key} {state.revision} {'verified' if state.verified else 'draft'}"
                )
    except (OSError, ValueError, RecursionError, OverflowError) as exc:
        fail(exc)


def fail(exc: Exception) -> None:
    if isinstance(exc, PermissionError):
        message = "Permission denied. Check authorized input and output paths."
    elif isinstance(exc, ValidationError):
        message = "Invalid scope or evidence fields. Check identity, dates, scope and simulation flags."
    elif type(exc) is ValueError and str(exc) in {
        "Trusted scope digest mismatch",
        "Native digest mismatch",
        "Incompatible native session",
        "CSV digest or record count mismatch",
        "Invalid row time",
        "Unsupported unified CSV columns",
        "Missing default indicator",
        "Conflicting or unverifiable CSV baseline",
    }:
        message = str(exc)
    else:
        message = "Check local evidence, sources, scope, and unused output paths under one directory."
    raise typer.BadParameter(message) from None


@unified.command("build")
def create(
    scope: Path = typer.Option(...),
    trusted_sha256: str = typer.Option(...),
    native: Path = typer.Option(...),
    csv: Path = typer.Option(...),
    output_dir: Path = typer.Option(...),
    lang: str = "fr",
    redact: bool = False,
    config: Path | None = None,
    dataset_only: bool = False,
    sources: Path | None = None,
) -> None:
    """Create a new dataset, bilingual reports and unsigned manifest."""
    try:
        local(output_dir)
        if lang not in ("fr", "en") or output_dir.exists() or config and not redact:
            raise ValueError
        bundle, records = assemble(scope, trusted_sha256, native, csv)
        rules, _ = inventory(sources)
        bundle = map_session(bundle, rules)
        if redact:
            bundle = sanitize(bundle, Policy.load(config))
        artifacts = {"session.json": bundle.model_dump_json().encode()}
        if not dataset_only:
            artifacts.update(render(bundle, lang))
        manifest = output_dir.absolute().parent / (output_dir.name + "-manifest.json")
        for filename, body in artifacts.items():
            records.append(
                (
                    output_dir / filename,
                    "unified"
                    if filename.endswith(".json")
                    else "html"
                    if filename.endswith(".html")
                    else "pdf",
                    Fingerprint.of(body),
                )
            )
        snapshot = build(manifest, bundle.session, records)
        for filename, body in artifacts.items():
            write_new(output_dir / filename, body)
        write_new(manifest, snapshot.model_dump_json(indent=2).encode())
        typer.echo(
            f"{len(bundle.rows)} observations, {len(bundle.counted)} distinct records, {len(bundle.assessments)} assessments. Protect manifest separately."
        )
    except (OSError, ValueError, RecursionError, OverflowError) as exc:
        fail(exc)
