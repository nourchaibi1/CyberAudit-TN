"""Shared text and accessible status palette for both renderers."""

import json
from importlib.resources import files

from cyberaudit.models import Status

from .models import Check

COLORS = {
    Status.PASS: "#087555",
    Status.FAIL: "#b72b42",
    Status.PARTIAL: "#b34a09",
    Status.MANUAL_REVIEW: "#2055ab",
    Status.NOT_ASSESSED: "#59677c",
    Status.NOT_APPLICABLE: "#68637b",
    Status.INSUFFICIENT_PERMISSIONS: "#946200",
    Status.ERROR: "#92386e",
}


def messages(lang: str) -> dict[str, str]:
    if lang not in ("fr", "en"):
        raise ValueError
    text: dict[str, str] = json.loads(
        files(__package__)
        .joinpath(f"translations/{lang}.json")
        .read_text(encoding="utf-8")
    )
    return text


def advice(row: Check, t: dict[str, str]) -> str:
    note = t["action_" + row.status]
    if row.status in (Status.FAIL, Status.PARTIAL, Status.MANUAL_REVIEW):
        note += " " + t["fix_" + row.id]
    return note
