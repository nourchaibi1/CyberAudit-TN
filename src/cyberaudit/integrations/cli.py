import json
from pathlib import Path

import typer

from cyberaudit.evidence.cli import safe_input
from cyberaudit.evidence.integrity import Fingerprint, Kind, build, local, write_new
from cyberaudit.evidence.redaction import Policy
from cyberaudit.reporting.imported import render
from cyberaudit.review import unique

from .dependency import inspect_distribution
from .models import Assessment
from .registry import ingest_file, providers, read

integrations = typer.Typer(help="Import authorized local assessments.")


@integrations.command("list")
def available() -> None:
    for p in providers.values():
        typer.echo(
            f"{p.name} {p.version} | {p.source} | {', '.join(p.platforms)} | {', '.join(p.formats)} | {p.limitations}"
        )


@integrations.command("check")
def check(root: Path = Path("private/third-party/HardeningKitty-master")) -> None:
    """Check known distribution hashes offline. No module import or execution."""
    typer.echo("Offline CSV import available. Automatic execution disabled.")
    try:
        typer.echo(inspect_distribution(root))
    except FileNotFoundError:
        raise typer.BadParameter(
            "Optional distribution incomplete or missing. Check --root."
        ) from None
    except PermissionError:
        raise typer.BadParameter(
            "Read permission denied. Use an authorized local copy."
        ) from None
    except (ValueError, OSError):
        raise typer.BadParameter(
            "Unrecognized distribution, unsafe path or integrity mismatch."
        ) from None


@integrations.command("import")
def ingest(
    provider: str = typer.Option(...),
    path: Path = typer.Option(..., "--input"),
    output: Path = typer.Option(...),
    encoding: str = "auto",
    redact: bool = False,
    config: Path | None = None,
    simulated: bool = False,
    language_warning: bool = typer.Option(
        False,
        "--language-warning",
        help="Record a language warning seen in the collection log.",
    ),
) -> None:
    """Import a single authorized Windows Audit CSV. No tools are executed."""
    if (
        provider not in providers
        or output.suffix.lower() != ".json"
        or config
        and not redact
    ):
        raise typer.BadParameter(
            "Check provider, JSON destination and --redact for --config."
        )
    with safe_input():
        result = ingest_file(
            provider,
            path,
            encoding=encoding,
            policy=Policy.load(config) if redact else None,
            simulated=simulated,
        )
        if language_warning:
            result = result.model_copy(update={"language_warning": True})
        body = result.model_dump_json().encode()
        if len(body) > 16_000_000:
            raise ValueError
        write_new(output, body)
        typer.echo(
            f"Imported {len(result.findings)} observations. SHA-256 (JSON) {Fingerprint.of(body).sha256}"
        )


@integrations.command("report")
def report(
    path: Path = typer.Option(..., "--input"),
    output_dir: Path = typer.Option(...),
    lang: str = "fr",
    sha256: str | None = None,
) -> None:
    """Create bilingual HTML, PDFs and a manifest under a new directory beside the JSON."""
    with safe_input():
        local(output_dir)
        data = read(path, ".json", 16_000_000)
        fp = Fingerprint.of(data)
        if (
            lang not in ("en", "fr")
            or output_dir.exists()
            or sha256
            and sha256 != fp.sha256
        ):
            raise ValueError
        audit = Assessment.model_validate(
            json.loads(data.decode(), object_pairs_hook=unique)
        )
        if audit.provider not in providers:
            raise ValueError
        audit = providers[audit.provider].for_report(audit)
        records: list[tuple[Path, Kind, Fingerprint]] = [(path, "audit", fp)]
        manifest = output_dir.absolute().parent / (output_dir.name + "-manifest.json")
        files = render(audit, lang)
        for name, body in files.items():
            records.append(
                (
                    output_dir / name,
                    "html" if name.endswith(".html") else "pdf",
                    Fingerprint.of(body),
                )
            )
        snapshot = build(manifest, str(audit.import_id), records)
        for name, body in files.items():
            write_new(output_dir / name, body)
        write_new(manifest, snapshot.model_dump_json(indent=2).encode())
