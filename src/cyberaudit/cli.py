"""Installed command-line entry point."""

import os
import re
from importlib.metadata import version
from pathlib import Path
from typing import Literal

import typer
from rich.console import Console
from rich.table import Table

from cyberaudit.core.executor import Diagnostic, execute
from cyberaudit.core.platform import detect
from cyberaudit.models import Audit, Finding, Record, Status
from cyberaudit.review import review

app = typer.Typer(no_args_is_help=True, add_completion=False)
app.add_typer(review, name="review")


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    show_version: bool = typer.Option(
        False, "--version", help="Show the installed version."
    ),
) -> None:
    """CyberAudit TN | Local runtime diagnostics and auditor reviews."""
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
def list_checks() -> None:
    """List runtime requirements without inspecting the host."""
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


@app.command()
def scan(
    local: bool = typer.Option(False, "--local"),
    output: Path | None = typer.Option(None, "--output"),
) -> None:
    """Run local runtime diagnostics only. Security controls remain unassessed."""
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
    console.print(
        f"{passed}/2 runtime requirements passed. Security controls NOT_ASSESSED."
    )
    if output:
        try:
            with open(
                output,
                "x",
                encoding="utf-8",
                opener=lambda path, flags: os.open(path, flags, 0o600),
            ) as stream:
                stream.write(report.model_dump_json(indent=2))
        except OSError:
            typer.echo(
                "Cannot create JSON. Check permissions and choose an unused filename.",
                err=True,
            )
            raise typer.Exit(1) from None
        console.print(f"Saved {output.name}")
    if passed != 2:
        raise typer.Exit(1)
