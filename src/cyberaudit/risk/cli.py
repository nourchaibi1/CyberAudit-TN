"""Read a verified unified session. All derived files use fresh destinations."""

import json
from pathlib import Path

import typer

from cyberaudit.evidence.integrity import (
    Fingerprint,
    Kind,
    build,
    compare,
    digest,
    json_source,
    local,
    read_manifest,
    write_new,
)
from cyberaudit.evidence.redaction import Policy
from cyberaudit.review import unique
from cyberaudit.unified.assemble import sanitize
from cyberaudit.unified.models import Dataset
from cyberaudit.unified.presentation import View, render

from .engine import Register, Review

risk = typer.Typer(
    no_args_is_help=True,
    help="Review unified findings with optional auditor estimates.",
)
Records = list[tuple[Path, Kind, Fingerprint]]


def load(
    manifest: Path, decisions: Path | None, redact: bool
) -> tuple[Dataset, Review | None, Records]:
    original = read_manifest(manifest)
    sources = [e for e in original.files if e.evidence_type == "unified"]
    if len(sources) != 1:
        raise ValueError
    session = manifest.parent / sources[0].filename
    records: Records = []
    for entry in original.files:
        path = manifest.parent / entry.filename
        fp = digest(path)
        if fp.size != entry.size or fp.sha256 != entry.sha256:
            raise ValueError
        records.append((path, entry.evidence_type, fp))
    body = session.read_bytes()
    data = Dataset.model_validate(
        json.loads(body.decode("utf-8-sig"), object_pairs_hook=unique)
    )
    compare(manifest, data.session, [(session, "unified", Fingerprint.of(body))])
    review = None
    if decisions:
        obj, fp = json_source(decisions)
        review = Review.model_validate(obj)
        records.append((decisions, "decisions", fp))
    if redact:
        data = sanitize(data, Policy())
    return data, review, records


def execute(
    manifest: Path,
    decisions: Path | None,
    output_dir: Path | None,
    lang: str,
    redact: bool,
    reports: bool,
) -> None:
    try:
        if lang not in ("en", "fr"):
            raise ValueError
        b, review, records = load(manifest, decisions, redact)
        reg = Register(b, review)
        if output_dir is None:
            typer.echo(
                f"Session {b.session} | {'SIMULATED' if b.simulated else 'REAL'}"
            )
            for item in reg.items:
                typer.echo(
                    f"{item.id}  {item.row.provider}  {item.row.status}  {item.validation}  {item.score or '-'}  {item.severity}"
                )
            return
        local(output_dir)
        if output_dir.exists():
            raise ValueError
        view = View(b, lang, reg).risk
        files = render(b, lang, review) if reports else {}
        files["register.json"] = view.export(b, "json")
        files["register.csv"] = view.export(b, "csv")
        kinds: dict[str, Kind] = {
            ".html": "html",
            ".pdf": "pdf",
            ".json": "risk",
            ".csv": "csv",
        }
        for filename, content in files.items():
            path = output_dir / filename
            records.append((path, kinds[path.suffix], Fingerprint.of(content)))
        dest = output_dir.with_name(output_dir.name + "-manifest.json")
        snapshot = build(dest, b.session, records)
        for filename, content in files.items():
            write_new(output_dir / filename, content)
        write_new(dest, snapshot.model_dump_json(indent=2).encode())
        typer.echo(
            f"{len(b.rows)} records | {reg.scored} scored | {reg.states['awaiting']} awaiting score | {reg.states['evidence']} evidence reviews"
        )
    except (ValueError, OSError, KeyError, OverflowError, RecursionError):
        raise typer.BadParameter(
            "Check the unified manifest, decisions, language and unused local destinations under the same parent."
        ) from None


@risk.command("assess")
def assess(
    manifest: Path = typer.Option(...),
    output_dir: Path = typer.Option(...),
    decisions: Path | None = None,
    lang: str = "en",
    redact: bool = False,
) -> None:
    """Generate bilingual reports and both register exports."""
    execute(manifest, decisions, output_dir, lang, redact, True)


@risk.command("list")
def listing(manifest: Path = typer.Option(...), decisions: Path | None = None) -> None:
    """List risk IDs, technical states and scores without auditor notes."""
    execute(manifest, decisions, None, "en", False, False)


@risk.command("export")
def export(
    manifest: Path = typer.Option(...),
    output_dir: Path = typer.Option(...),
    decisions: Path | None = None,
    lang: str = "en",
    redact: bool = False,
) -> None:
    """Export JSON and CSV without rendering reports."""
    execute(manifest, decisions, output_dir, lang, redact, False)
