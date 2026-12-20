"""Conservative field-level suppression for saved native exports."""

import re
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from cyberaudit.compliance import NativeReport, load_catalog, map_results
from cyberaudit.core.platform import Environment

from .integrity import Frozen, json_source

MASK = "[REDACTED]"
WINDOWS_RELEASES = {"10", "11"}
CPU_ARCHITECTURES = {
    "amd64": "AMD64",
    "x64": "AMD64",
    "x86_64": "AMD64",
    "arm64": "ARM64",
    "aarch64": "ARM64",
    "x86": "x86",
    "i386": "x86",
    "i686": "x86",
}


def strict_environment(env: Environment) -> dict[str, str]:
    """Rebuild the Windows label from whole allowed values, never substrings."""
    if env.system != "Windows":
        raise ValueError("Unsupported system")
    return {
        "system": "Windows",
        "release": env.release if env.release in WINDOWS_RELEASES else MASK,
        "architecture": CPU_ARCHITECTURES.get(env.architecture.lower(), MASK),
        "python": MASK,
    }


Term = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)
]


class Policy(Frozen):
    """Strict suppresses free text. Targeted keeps fields without recognized clues."""

    mode: Literal["strict", "targeted"] = "strict"
    literals: tuple[Term, ...] = Field(default=(), max_length=128)

    @classmethod
    def load(cls, path: Path | None) -> "Policy":
        return cls.model_validate(json_source(path)[0]) if path else cls()

    def clean(self, text: str) -> str:
        if self.mode == "strict" or sensitive(text):
            return MASK
        folded = text.casefold()
        if any(x.casefold() in folded for x in self.literals):
            return MASK
        return text


# Discard the whole affected field, including wrapped values and quoted secrets.
SIGNALS = re.compile(
    r"""@|\\|(?:^|[\s=:'"(\[])/[^\s]|\b(?:\d{1,3}\.){3}\d{1,3}\b|"""
    r"\b(?:(?:host|computer|machine|device|account)(?:[_ -]?name)?|"
    r"user(?:[_ -]?(?:name|id))?|login|domain|nom d.utilisateur|poste|utilisateur|"
    r"pass(?:word|wd)?|pwd|mot de passe|secret|credentials?|cookie|authorization|"
    r"(?:access|refresh|id|auth)?[_ -]?token|api[_ -]?key|client[_ -]?secret|"
    r"computer[_ -]?id|nom de machine|(?:ip|ipv6)[_ -]?address)\b"
    r"""[ '"\t]*(?:[:=]|\bis\b)|"""
    r"\b(?:bearer|basic)\s+\S+|-----BEGIN [^\n]*PRIVATE KEY|"
    r"\b(?:gh[pousr]_|github_pat_|sk-|eyJ)[\w.-]{8,}|"
    r"\b(?:desktop|laptop|pc|ws|srv|win)-[\w-]+|"
    r"\.(?:local|lan|internal|corp)\b",
    re.I | re.M,
)


def sensitive(text: str) -> bool:
    if SIGNALS.search(text):
        return True
    for token in re.findall(r"[0-9a-fA-F:.]+", text):
        if token.count(".") < 3 and token.count(":") < 2:
            continue
        for candidate in (token.strip("."), token.partition(":")[0]):
            try:
                ip_address(candidate)
                return True
            except ValueError:
                continue
    return False


def sanitize(data: object, policy: Policy) -> NativeReport:
    """Rebuild only known schema fields. Never mutate the input object."""
    audit = NativeReport.model_validate(data)
    map_results(data, load_catalog(), {})
    if {x.check_id for x in audit.runtime} != {"platform", "python-version"}:
        raise ValueError("Unknown runtime field")
    copy = audit.model_dump(mode="json")
    if policy.mode == "strict":
        copy["session"]["environment"] = strict_environment(audit.session.environment)
    else:
        env = copy["session"]["environment"]
        for name in ("release", "architecture", "python"):
            env[name] = policy.clean(env[name])
    for row in copy["native"]:
        for name in ("expected", "observed"):
            row[name] = policy.clean(row[name])
    return NativeReport.model_validate(copy)
