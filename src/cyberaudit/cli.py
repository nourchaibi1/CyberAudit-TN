"""Installed command-line entry point."""

import os
import re
from collections import Counter
from importlib.metadata import version
from pathlib import Path
from typing import Literal

import typer
from rich.console import Console
from rich.markup import escape
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
)
from rich.table import Table

from cyberaudit.checks import REGISTRY, CheckResult
from cyberaudit.compliance import NativeReport, compliance
from cyberaudit.core.executor import Diagnostic, execute
from cyberaudit.core.platform import detect
from cyberaudit.core.windows import run_probe
from cyberaudit.evidence.cli import evidence
from cyberaudit.integrations.cli import integrations
from cyberaudit.models import Audit, Finding, Record, Status
from cyberaudit.reporting.generator import report
from cyberaudit.review import review
from cyberaudit.risk.cli import risk
from cyberaudit.unified.cli import unified

app = typer.Typer(no_args_is_help=True, add_completion=False)
app.command()(report)
app.add_typer(unified, name="unified")
app.add_typer(risk, name="risk")
app.add_typer(integrations, name="integrations")
app.add_typer(evidence, name="evidence")
app.add_typer(review, name="review")
app.add_typer(compliance, name="compliance")


@app.command()
def gui(
    port: int = typer.Option(8765, min=1024, max=65535), open_browser: bool = True
) -> None:
    """Start the offline Windows workspace on loopback."""
    try:
        from cyberaudit.gui.server import launch

        launch(port, open_browser)
    except ImportError:
        typer.echo("Missing GUI dependencies. Reinstall the local package.", err=True)
        raise typer.Exit(1) from None
    except (OSError, ValueError, RuntimeError):
        typer.echo(
            "Cannot open the local workspace. Check profile permissions or use --port 8766.",
            err=True,
        )
        raise typer.Exit(1) from None


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    show_version: bool = typer.Option(
        False, "--version", help="Show the installed version."
    ),
) -> None:
    """CyberAudit TN | Local assessments, ANCS mapping and offline reports."""
    if show_version:
        typer.echo(f"CyberAudit TN {version('cyberaudit-tn')}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())


@app.command()
def doctor() -> None:
    """Check platform and Python availability without running an audit."""
    env = detect()
    result = execute(Diagnostic.PYTHON_VERSION)
    table = Table("Capability", "Value", title="CyberAudit TN | Runtime")
    for key, value in env.model_dump().items():
        table.add_row(key.title(), str(value))
    table.add_row("Python subprocess", result.status)
    Console(markup=False).print(table)
    if env.system == "Unsupported" or result.status != "OK":
        raise typer.Exit(1)


class RuntimeReport(Record):
    """Local interpreter compatibility only."""

    scope: Literal["runtime_only"] = "runtime_only"
    security_assessment: Literal["NOT_ASSESSED"] = "NOT_ASSESSED"
    session: Audit
    results: tuple[Finding, Finding]


checks = typer.Typer()
app.add_typer(checks, name="checks", help="Available runtime diagnostics.")
LABELS = {"platform": "Windows or Linux", "python-version": "Python 3.11 or newer"}


@checks.command("list")
def list_checks(
    native: bool = typer.Option(
        False, "--native", help="List native configuration checks instead."
    ),
) -> None:
    """List runtime requirements without inspecting the host."""
    if native:
        table = Table(
            title="Native configuration checks (read-only)",
        )
        table.add_column("ID", no_wrap=True)
        for heading in ("Check", "OS", "Admin", "Expected"):
            table.add_column(heading)
        for item in REGISTRY.values():
            admin = "likely" if item.needs_admin else "no"
            table.add_row(item.id, item.title, item.system, admin, item.expected)
        Console().print(table)
        return
    table = Table("ID", "Requirement", title="Runtime diagnostics only")
    for key, label in LABELS.items():
        table.add_row(key, label)
    Console().print(table)


def interpreter_status() -> Status:
    """Discard raw output and classify only a recognized version."""
    result = execute(Diagnostic.PYTHON_VERSION)
    if result.status == "MISSING":
        return Status.NOT_ASSESSED
    if result.status == "INSUFFICIENT_PERMISSIONS":
        return Status.INSUFFICIENT_PERMISSIONS
    match = re.fullmatch(r"Python ([0-9]{1,3})\.([0-9]{1,3})\.[0-9]+", result.output)
    if result.status != "OK" or not match:
        return Status.ERROR
    return Status.PASS if tuple(map(int, match.groups())) >= (3, 11) else Status.FAIL


def run_native(console: Console, system: str) -> tuple[CheckResult, ...]:
    """Run every registered check with a progress bar. Read-only, no elevation."""
    results: list[CheckResult] = []
    with Progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Native checks", total=len(REGISTRY))
        for item in REGISTRY.values():
            progress.update(task, description=f"Running {item.id}")
            results.append(item.run(run_probe, system))
            progress.advance(task)
    return tuple(results)


def show_native(console: Console, results: tuple[CheckResult, ...]) -> dict[str, int]:
    """Print the native results table and return status counts."""
    table = Table(title="Native configuration checks")
    table.add_column("Check", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Observed")
    for item in results:
        table.add_row(item.check_id, item.status.value, escape(item.observed))
    console.print(table)
    counts = Counter(item.status.value for item in results)
    console.print(" | ".join(f"{name}: {number}" for name, number in counts.items()))
    console.print("Technical evidence only. No regulatory compliance determination.")
    return dict(counts)


@app.command()
def scan(
    local: bool = typer.Option(False, "--local"),
    output: Path | None = typer.Option(None, "--output"),
    native: bool = typer.Option(
        False, "--native", help="Also run native read-only configuration checks."
    ),
) -> None:
    """Run local runtime diagnostics. Native checks are opt-in with --native."""
    if not local:
        raise typer.BadParameter("Specify --local.")
    if output and (
        output.parent != Path(".")
        or not re.fullmatch(r"[A-Za-z0-9_-]+\.json", output.name)
    ):
        raise typer.BadParameter("Use a local filename such as audit.json.")
    console = Console()
    with console.status("Checking local runtime..."):
        session = Audit(environment=detect(), simulated=False)
        supported = session.environment.system != "Unsupported"
        report = RuntimeReport(
            session=session,
            results=(
                Finding(
                    check_id="platform",
                    status=Status.PASS if supported else Status.FAIL,
                ),
                Finding(check_id="python-version", status=interpreter_status()),
            ),
        )
    table = Table("Requirement", "Status", title="Local runtime diagnostics")
    for finding in report.results:
        table.add_row(LABELS[finding.check_id], finding.status.value)
    console.print(table)
    passed = sum(item.status == Status.PASS for item in report.results)
    if native:
        console.print(f"{passed}/2 runtime requirements passed.")
        results = run_native(console, session.environment.system)
        summary = show_native(console, results)
        payload: Record = NativeReport(
            session=session,
            runtime=report.results,
            native=results,
            summary=summary,
        )
    else:
        console.print(
            f"{passed}/2 runtime requirements passed. Security controls NOT_ASSESSED."
        )
        payload = report
    if output:
        try:
            with open(
                output,
                "x",
                encoding="utf-8",
                opener=lambda path, flags: os.open(path, flags, 0o600),
            ) as stream:
                stream.write(payload.model_dump_json(indent=2))
        except OSError:
            typer.echo(
                "Cannot create JSON. Check permissions and choose an unused filename.",
                err=True,
            )
            raise typer.Exit(1) from None
        console.print(f"Saved {output.name}")
    if passed != 2:
        raise typer.Exit(1)
