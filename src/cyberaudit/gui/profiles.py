"""Approved evidence references only. Each selection needs an independent auditor decision."""

from datetime import date
from typing import Annotated, Literal

from pydantic import Field

from cyberaudit.evidence.integrity import Frozen

from .core import CORE
from .store import State, Store, now

ROUTES = {
    "native": (
        "PR.PS-01",
        "supporting",
        "Windows settings sample a baseline",
        "One host only",
        "Paramètres Windows observés",
        "Un seul poste",
    ),
    "csv": (
        "PR.PS-01",
        "conditional",
        "HardeningKitty checks compare settings",
        "Verify target and baseline",
        "Comparaison HardeningKitty",
        "Vérifier cible et référence",
    ),
    "network": (
        "ID.AM-03",
        "conditional",
        "Observed interfaces or services help trace flows",
        "Attach separate evidence of authorized network communications and data flows",
        "Interfaces ou services observés",
        "Joindre une preuve distincte des communications réseau et des flux de données autorisés",
    ),
    "asset": (
        "ID.AM-01",
        "direct",
        "Inventory identifies recorded devices",
        "Observed devices only. Inventory completeness is unverified",
        "Appareils inventoriés",
        "Appareils observés uniquement. Exhaustivité non vérifiée",
    ),
    "ancs:5.18": (
        "PR.AA-05",
        "supporting",
        "ANCS v3.1 access rights review",
        "Check scope and separation of duties",
        "Revue des droits ANCS v3.1",
        "Vérifier périmètre et séparation des tâches",
    ),
    "iso:5.18": (
        "PR.AA-05",
        "supporting",
        "ISO/IEC 27002:2022 access rights review",
        "Confirm least privilege in practice",
        "Revue des droits ISO/IEC 27002:2022",
        "Confirmer le moindre privilège",
    ),
    "risk": (
        "ID.RA-04",
        "direct",
        "Recorded likelihood and impact",
        "Review validation and assumptions",
        "Vraisemblance et impact enregistrés",
        "Vérifier validation et hypothèses",
    ),
}

Text = Annotated[str, Field(max_length=1500)]


class Outcome(Frozen):
    ref: str
    scope: Text
    status: Literal["pending", "absent", "partial", "met", "na"]
    current: Text = ""
    target: Text = ""
    comparison: Literal["unknown", "gap", "aligned"] = "unknown"
    improvement: Text = ""
    priority: Literal["", "high", "medium", "low"] = ""
    owner: Text = ""
    due: date | None = None
    flow_file: Text = ""
    links: list[Text] = Field(default_factory=list, max_length=100)


def candidates(a: State) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}

    def add(source: str, key: str, *files: str) -> None:
        if all(a["integrity"].get(k) == "ok" for k in files):
            result[source + "/" + key] = list(dict.fromkeys(files))

    for f in a["files"]:
        if f["kind"] in {"audit", "attachment", "csv", "local", "nmap"}:
            add("file", f["key"], f["key"])
    for source in ("native", "csv"):
        if a.get(source):
            add(source, a[source], a[source])
    for key, asset in a.get("assets", {}).items():
        for obs in asset["history"]:
            add("network", obs["ref"], obs["ref"])
            add("asset", key + "/" + obs["ref"], obs["ref"])
    for ref, answer in a.get("answers", {}).items():
        if ref in ROUTES and answer["final"]:
            add(ref, "review", *answer["evidence"])
    for risk in a["risks"]:
        likelihood, impact = risk.get("likelihood"), risk.get("impact")
        if (
            type(likelihood) is int
            and type(impact) is int
            and 1 <= likelihood <= 5
            and 1 <= impact <= 5
            and risk.get("score") == likelihood * impact
            and (risk.get("rationale") or "").strip()
        ):
            add("risk", risk["id"])
    return result


def supported(profile: State, view: State, options: dict[str, list[str]]) -> bool:
    links = profile.get("links", [])
    if any(link not in options for link in links):
        return False
    if profile.get("ref") != "ID.AM-03":
        return True
    flow = profile.get("flow_file")
    observations = {f["key"] for f in view["files"] if f["kind"] in {"local", "nmap"}}
    required = profile.get("status") in {"partial", "met"} or any(
        link.startswith("network/") or link.removeprefix("file/") in observations
        for link in links
    )
    if not flow:
        return not required
    observation_hashes = {
        f["sha256"] for f in view["files"] if f["key"] in observations
    }
    return "file/" + flow in options and any(
        f["key"] == flow
        and f["kind"] == "attachment"
        and f["sha256"] not in observation_hashes
        for f in view["files"]
    )


def save(store: Store, a: State, data: State, view: State) -> State:
    item = Outcome.model_validate(data)
    if (
        item.ref not in CORE
        or not item.scope.strip()
        or (item.status != "pending" and not item.current.strip())
    ):
        raise ValueError
    if item.comparison != "unknown" and (
        item.status in {"na", "pending"} or not item.target.strip()
    ):
        raise ValueError
    if item.status == "na" and item.target.strip():
        raise ValueError
    options = candidates(view)
    files = set()
    for link in item.links:
        source = link.split("/")[0]
        if link not in options or (source != "file" and ROUTES[source][0] != item.ref):
            raise ValueError
        files.update(options[link])
    if item.flow_file:
        if item.ref != "ID.AM-03":
            raise ValueError
        files.add(item.flow_file)
    if not supported(item.model_dump(), view, options):
        raise ValueError
    for key in files:
        store.read(a, key)
    record = item.model_dump(mode="json")
    record.update(links=sorted(set(item.links)), evidence=sorted(files), updated=now())
    profiles = a.setdefault("profiles", {})
    before = profiles.get(item.ref)
    profiles[item.ref] = record
    return dict(ref=item.ref, before=before, after=record)
