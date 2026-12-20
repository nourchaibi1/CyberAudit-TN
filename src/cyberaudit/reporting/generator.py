"""Offline report command with exclusive output creation."""

from pathlib import Path

import typer

from cyberaudit.evidence.integrity import (
    Fingerprint,
    Kind,
    build,
    compare,
    local,
    write_new,
)
from cyberaudit.evidence.redaction import Policy

from . import html, pdf
from .models import snapshot


def report(
    path: Path = typer.Option(..., "--input", help="Saved ANCS mapping JSON."),
    fmt: str = typer.Option(..., "--format", help="html, pdf or all."),
    lang: str = typer.Option("fr", "--lang", help="Initial language: fr or en."),
    output: Path | None = typer.Option(None, "--output", help="New HTML or PDF path."),
    output_dir: Path | None = typer.Option(
        None, "--output-dir", help="Directory for all three files with --format all."
    ),
    audit_input: Path | None = typer.Option(
        None,
        "--audit-input",
        help="Matching native Windows JSON for original observations.",
    ),
    redact: bool = typer.Option(
        False, "--redact", help="Suppress sensitive evidence before rendering."
    ),
    config: Path | None = typer.Option(
        None, "--config", help="Redaction policy JSON. Requires --redact."
    ),
    manifest: Path | None = typer.Option(
        None,
        "--manifest",
        help="Create a separate manifest above all inputs and reports.",
    ),
    trusted: Path | None = typer.Option(
        None, "--trusted-manifest", help="Require exact input matches before rendering."
    ),
) -> None:
    """Generate reports offline. Optionally check input bytes against a trusted manifest."""
    if lang not in {"en", "fr"} or fmt not in {"html", "pdf", "all"}:
        raise typer.BadParameter("Use en or fr and html, pdf or all.")
    if fmt == "all":
        if not output_dir or output:
            raise typer.BadParameter("Use only --output-dir with all.")
        paths = {k: output_dir / f"audit-{k}.pdf" for k in ("fr", "en")}
        paths["html"] = output_dir / f"audit-{lang}.html"
    elif not output or output_dir or output.suffix.lower() != "." + fmt:
        raise typer.BadParameter("Provide --output with the matching file extension.")
    else:
        paths = {"html" if fmt == "html" else lang: output}
    try:
        if config and not redact:
            raise typer.BadParameter("--config requires --redact.")
        for dest in paths.values():
            local(dest)
        if any(dest.exists() for dest in paths.values()):
            raise typer.BadParameter(
                "Choose a new output filename. Existing files are protected."
            )
        review = snapshot(path, audit_input, Policy.load(config) if redact else None)
        records: list[tuple[Path, Kind, Fingerprint]] = [
            (path, "mapping", review.mapping_digest)
        ]
        if audit_input and review.audit_digest:
            records.append((audit_input, "audit", review.audit_digest))
        if trusted:
            try:
                compare(trusted, review.session, records)
            except (ValueError, OSError, RecursionError, OverflowError):
                raise typer.BadParameter(
                    "Trusted manifest is invalid or inputs do not match. No reports written."
                ) from None
            review = review.model_copy(update={"compared": True})
        artifacts = {
            k: pdf.render(review, k)
            for k in (("en", "fr") if fmt != "pdf" else (lang,))
        }
        if "html" in paths:
            artifacts["html"] = html.render(review, lang, artifacts)
        if manifest:
            for key, dest in paths.items():
                records.append(
                    (
                        dest,
                        "html" if key == "html" else "pdf",
                        Fingerprint.of(artifacts[key]),
                    )
                )
            try:
                bundle = build(manifest, review.session, records)
            except ValueError:
                raise typer.BadParameter(
                    "Use a new JSON manifest beside or above all inputs and reports."
                ) from None
            paths["manifest"] = manifest
            artifacts["manifest"] = bundle.model_dump_json(indent=2).encode()
        for key, dest in paths.items():
            write_new(dest, artifacts[key])
            typer.echo(f"Saved {dest}")
    except (ValueError, RecursionError, OverflowError) as exc:
        raise typer.BadParameter(
            "Invalid mapping or mismatched Windows export. Check session, catalog, statuses and timestamps."
        ) from exc
    except OSError as exc:
        raise typer.BadParameter(
            "Check local file access and use unused output paths."
        ) from exc
