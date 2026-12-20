"""Evidence commands. Avoid echoing user-supplied data on validation errors."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated
from uuid import UUID

import typer

from cyberaudit.compliance import load_catalog, map_results
from cyberaudit.reporting.models import SavedReport, from_mapping

from .integrity import (
    Fingerprint,
    Kind,
    build,
    digest,
    json_source,
    read_manifest,
    write_new,
)
from .redaction import Policy, sanitize

evidence = typer.Typer(help="Fingerprint, compare and redact local evidence.")


@contextmanager
def safe_input() -> Iterator[None]:
    try:
        yield
    except (ValueError, OSError, RecursionError, OverflowError):
        raise typer.BadParameter(
            "Check file type, session, read access and unused local output paths."
        ) from None


@evidence.command("hash")
def hash_files(
    paths: Annotated[
        list[Path], typer.Option("--input", help="Repeat for more files.")
    ],
    manifest: Path | None = typer.Option(None, "--manifest"),
    session_id: UUID | None = typer.Option(
        None, "--session-id", help="Required for a report-only manifest."
    ),
) -> None:
    """Hash raw bytes. Optionally write a new, unsigned session manifest."""
    with safe_input():
        records: list[tuple[Path, Kind, Fingerprint]] = []
        for path in paths:
            kind: Kind
            if manifest and path.suffix.lower() == ".json":
                raw, value = json_source(path)
                if isinstance(raw, dict) and "catalog" in raw:
                    current = UUID(from_mapping(raw, value).session)
                    kind = "mapping"
                else:
                    current = map_results(raw, load_catalog(), {}).session_id
                    kind = "audit"
                if session_id and current != session_id:
                    raise ValueError
                session_id = current
                records.append((path, kind, value))
            else:
                value = digest(path)
                if manifest:
                    if path.suffix.lower() == ".html":
                        kind = "html"
                    elif path.suffix.lower() == ".pdf":
                        kind = "pdf"
                    else:
                        raise ValueError
                    records.append((path, kind, value))
            typer.echo(f"SHA-256 {value.sha256}  {value.size} bytes  {path.name}")
        if manifest:
            if not session_id:
                raise typer.BadParameter(
                    "Provide --session-id for report-only manifests."
                )
            m = build(manifest, str(session_id), records)
            write_new(manifest, m.model_dump_json(indent=2).encode())
            typer.echo("Unsigned manifest saved. Protect the original separately.")


@evidence.command("verify")
def verify_files(manifest: Path = typer.Option(..., "--manifest")) -> None:
    """Compare every listed file with a trusted local manifest."""
    failed = False
    with safe_input():
        m = read_manifest(manifest)
        for entry in m.files:
            try:
                value = digest(manifest.parent / entry.filename)
                status = (
                    "OK"
                    if (value.sha256, value.size) == (entry.sha256, entry.size)
                    else "MODIFIED"
                )
            except FileNotFoundError:
                status = "MISSING"
            except (OSError, ValueError):
                status = "UNREADABLE"
            typer.echo(f"{status}  {entry.filename}")
            failed |= status != "OK"
    typer.echo("Unsigned comparison only. Authenticity is not established.")
    if failed:
        raise typer.Exit(1)


@evidence.command("redact")
def redact_file(
    path: Path = typer.Option(..., "--input"),
    output: Path = typer.Option(..., "--output"),
    config: Path | None = typer.Option(
        None, "--config", help="Private policy JSON with mode and literals."
    ),
) -> None:
    """Write a separate sanitized native audit or validated mapping copy."""
    with safe_input():
        if output.suffix.lower() != ".json":
            raise typer.BadParameter("Use a new .json output file.")
        policy = Policy.load(config)
        raw, value = json_source(path)
        if isinstance(raw, dict) and "catalog" in raw:
            from_mapping(raw, value)
            body = SavedReport.model_validate(raw).model_dump_json(indent=2)
        else:
            body = sanitize(raw, policy).model_dump_json(indent=2)
        write_new(output, body.encode())
    typer.echo(
        "Separate JSON copy saved. Session and technical metadata retained. Review before sharing."
    )
