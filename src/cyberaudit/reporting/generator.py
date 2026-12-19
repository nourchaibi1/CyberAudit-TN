"""Offline report command with exclusive output creation."""

import os
from pathlib import Path

import typer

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
) -> None:
    """Generate a local report from saved results. No new audit or verification."""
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
        for dest in [path, *([audit_input] if audit_input else []), *paths.values()]:
            if (
                dest.anchor.startswith(("//", "\\\\"))
                or ".." in dest.parts
                or ":" in str(dest)[len(dest.anchor) :]
                or dest.is_symlink()
                or any(parent.is_symlink() for parent in dest.parents)
            ):
                raise typer.BadParameter(
                    "Use local paths without traversal or symbolic links."
                )
        if any(dest.exists() for dest in paths.values()):
            raise typer.BadParameter(
                "Choose a new output filename. Existing files are protected."
            )
        review = snapshot(path, audit_input)
        artifacts = {
            k: pdf.render(review, k)
            for k in (("en", "fr") if fmt != "pdf" else (lang,))
        }
        if "html" in paths:
            artifacts["html"] = html.render(review, lang, artifacts)
        for key, dest in paths.items():
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with open(dest, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as stream:
                stream.write(artifacts[key])
            typer.echo(f"Saved {dest}")
    except (ValueError, RecursionError, OverflowError) as exc:
        raise typer.BadParameter(
            "Invalid mapping or mismatched Windows export. Check session, catalog, statuses and timestamps."
        ) from exc
    except OSError as exc:
        raise typer.BadParameter(
            "Check local file access and use unused output paths."
        ) from exc
