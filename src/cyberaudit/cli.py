"""Installed command-line entry point."""

from importlib.metadata import version

import typer
from rich.console import Console
from rich.table import Table

from cyberaudit.core.executor import Diagnostic, execute
from cyberaudit.core.platform import detect

app = typer.Typer(no_args_is_help=True, add_completion=False)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    show_version: bool = typer.Option(
        False, "--version", help="Show the installed version."
    ),
) -> None:
    """CyberAudit TN | Local runtime diagnostics."""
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
