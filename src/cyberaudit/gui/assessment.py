"""Technical reference approvals are separate from legacy rules and audit decisions."""

import json
from pathlib import Path

from .store import State


def catalog(*, published: bool = False) -> State:
    data: State = json.loads(
        Path(__file__).parents[1].joinpath("assessment.json").read_text(encoding="utf8")
    )
    for control in data["controls"]:
        links = []
        for item in data["links"]:
            if item["ref"] != control["ref"]:
                continue
            source = item["source"]
            mode = (
                "manual"
                if source in {"owner", "criticality"}
                else "import"
                if source == "nmap" or source.isdigit()
                else "automated"
            )
            links.append(
                dict(
                    item,
                    mode=mode,
                    status="approved_reference"
                    if published and item.get("approvedReferences")
                    else "draft",
                )
            )
        control.update(
            links=links,
            manual=True,
            evidence=sorted({x["relevance"] for x in links}) or ["unavailable"],
        )
    del data["links"]
    return data


def available(state: State) -> list[str]:
    """Count eligible observations only, independently of pass/fail."""
    sources = set()
    for row in state["rows"]:
        # Existing selectors enforce provider, target and baseline for HK.
        if row["status"] in {"PASS", "FAIL", "PARTIAL"} and any(
            link["framework"] == "ANCS" for link in row["links"]
        ):
            sources.add(row["control"])
    for asset in state.get("assets", {}).values():
        valid = {
            h["source"]
            for h in asset["history"]
            if state["integrity"].get(h["ref"]) == "ok"
        }
        if valid:
            sources.update(valid)
            if asset["owner"].strip():
                sources.add("owner")
            if asset["criticality"] != "unknown":
                sources.add("criticality")
    return sorted(sources)
