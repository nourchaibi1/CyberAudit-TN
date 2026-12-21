"""Create fictional source files and sample auditor estimates only."""

import sys
from pathlib import Path

from unified_sample import CSV, sample

from cyberaudit.evidence.integrity import write_new
from cyberaudit.risk.engine import Decision, Review, identifier
from cyberaudit.unified.assemble import assemble


def demo(folder: Path) -> str:
    csv = CSV.replace(
        "4411,Office,PowerPoint macro policy,Passed,1,1,Passed",
        "4411,Office,PowerPoint macro policy,High,0,1,Failed",
    )
    pin = sample(folder, csv)
    bundle, _ = assemble(
        folder / "scope.json", pin, folder / "native.json", folder / "audit.csv"
    )
    assert bundle.simulated
    cases = {
        "4407": (
            5,
            5,
            "Frequent external spreadsheets on a fictional payment workstation.",
        ),
        "win-password-policy": (
            3,
            4,
            "Frequent local sign-ins on a simulated shared terminal with sensitive files.",
        ),
        "4411": (
            2,
            3,
            "Occasional external presentations in an isolated training environment.",
        ),
        "win-lockout-policy": (
            1,
            2,
            "Infrequent logins on a nonessential lab terminal with a spare.",
        ),
    }
    decisions = {
        identifier(r): Decision(
            likelihood=chance,
            impact=i,
            rationale=note,
            validation="validated" if chance in (1, 3) else "provisional",
            treatment="mitigate",
        )
        for r in bundle.assessments
        if r.control in cases
        for chance, i, note in [cases[r.control]]
    }
    review = Review(session=bundle.session, decisions=decisions)
    write_new(folder / "decisions.json", review.model_dump_json(indent=2).encode())
    return pin


if __name__ == "__main__":
    print(demo(Path(sys.argv[1])))
