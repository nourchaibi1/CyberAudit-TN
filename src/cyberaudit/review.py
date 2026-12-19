"""Offline questionnaires for auditor-supplied decisions."""

import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Literal

import typer
from pydantic import Field
from rich.console import Console
from rich.table import Table

from cyberaudit.models import Record, Status

review = typer.Typer(
    help="Prepare and read auditor decisions without inspecting a host."
)
System = Literal["windows", "linux"]
QUESTIONS = {
    "windows": {
        "defender": "Does the Defender status meet the approved endpoint policy?",
        "firewall": "Do all applicable firewall profiles match the approved policy?",
        "smb1": "Does SMBv1 use match the approved legacy protocol policy?",
        "password": "Does the password policy meet the applicable baseline?",
        "lockout": "Does the account lockout policy meet the applicable baseline?",
        "administrators": "Has local administrator membership been approved?",
        "bitlocker": "Does BitLocker coverage meet the volume protection policy?",
        "updates": "Does Windows Update follow the approved update policy?",
        "rdp": "Does Remote Desktop access match the approved scope?",
        "uac": "Does User Account Control match the approved baseline?",
    },
    "linux": {
        "ssh_root": "Does SSH root access match the approved access policy?",
        "ssh_password": "Does SSH password authentication match the approved policy?",
        "password": "Does the password policy meet the applicable baseline?",
        "firewall": "Does the firewall status meet the approved network policy?",
        "privileged": "Have privileged accounts been approved?",
        "permissions": "Do sensitive file permissions match the approved baseline?",
        "updates": "Are security updates within the approved maintenance window?",
        "services": "Are listening services covered by the approved service inventory?",
        "logging": "Does audit logging meet the applicable logging policy?",
        "encryption": "Does disk encryption cover the required volumes?",
    },
}


class Review(Record):
    """Decisions declared by an auditor, without raw evidence or identity fields."""

    system: System
    source: Literal["manual", "authorized_import"]
    simulated: bool = Field(strict=True)
    answers: dict[str, Status]


def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject ambiguous JSON instead of silently replacing an answer."""
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def display(data: Review) -> None:
    """Show all topics, including unanswered questions."""
    console = Console()
    table = Table(
        "Topic",
        "Auditor question",
        "Declared status",
        title=f"{data.system} | {data.source} | {'SIMULATED' if data.simulated else 'Declared real'}",
    )
    counts: Counter[Status] = Counter()
    for key, prompt in QUESTIONS[data.system].items():
        status = data.answers.get(key, Status.NOT_ASSESSED)
        counts[status] += 1
        table.add_row(key, prompt, status.value)
    console.print(table)
    console.print(" | ".join(f"{s.value}: {n}" for s, n in counts.items()))
    console.print(
        "Auditor declarations only. No host inspection or compliance determination."
    )


@review.command()
def template(
    system: str = typer.Option(..., "--system"),
    output: Path = typer.Option(..., "--output"),
) -> None:
    """Create a blank Windows or Linux JSON questionnaire."""
    if (
        system not in QUESTIONS
        or output.parent != Path(".")
        or not re.fullmatch(r"[A-Za-z0-9_-]+\.json", output.name)
    ):
        raise typer.BadParameter(
            "Use windows or linux and a local filename like review.json."
        )
    data = Review.model_validate(
        dict(
            system=system,
            source="manual",
            simulated=True,
            answers=dict.fromkeys(QUESTIONS[system], Status.NOT_ASSESSED),
        )
    )
    try:
        with open(
            output, "x", encoding="utf-8", opener=lambda p, f: os.open(p, f, 0o600)
        ) as stream:
            stream.write(data.model_dump_json(indent=2))
    except OSError:
        typer.echo(
            "Cannot create questionnaire. Choose a new writable filename.", err=True
        )
        raise typer.Exit(1) from None
    display(data)


@review.command("import")
def read_review(path: Path = typer.Option(..., "--input")) -> None:
    """Validate and summarize a normalized JSON review without saving a copy."""
    try:
        if not path.is_file() or path.suffix.lower() != ".json":
            raise ValueError
        with path.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError
        data = Review.model_validate(
            json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
        )
        if data.answers.keys() - QUESTIONS[data.system].keys():
            raise ValueError
    except (ValueError, OSError, RecursionError):
        typer.echo(
            "Invalid review. Check the template, topic names, statuses and 64 KiB limit.",
            err=True,
        )
        raise typer.Exit(1) from None
    display(data)
