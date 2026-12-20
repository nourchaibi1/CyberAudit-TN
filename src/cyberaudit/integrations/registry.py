"""Offline orchestration entry point. Registration never loads external tools."""

from pathlib import Path

from cyberaudit.evidence.integrity import Fingerprint, local
from cyberaudit.evidence.redaction import Policy

from .base import Provider
from .hardeningkitty import HardeningKitty
from .models import Assessment

providers: dict[str, Provider] = {HardeningKitty.name: HardeningKitty()}


def read(path: Path, suffix: str, limit: int) -> bytes:
    local(path)
    if path.suffix.lower() != suffix or not path.is_file():
        raise ValueError("Invalid evidence path")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("Invalid evidence size")
    return data


def ingest_file(
    name: str,
    path: Path,
    *,
    encoding: str = "auto",
    policy: Policy | None = None,
    simulated: bool = False,
) -> Assessment:
    """Dispatch only explicitly registered file adapters, with no collection step."""
    provider = providers.get(name)
    if provider is None or path.suffix[1:].upper() not in provider.formats:
        raise ValueError("Unknown provider or unsupported format")
    data = read(path, path.suffix.lower(), provider.max_bytes)
    audit = provider.parse(data, encoding, policy, simulated)
    if (
        audit.provider != name
        or audit.source != Fingerprint.of(data)
        or audit.simulated != simulated
        or audit.redaction != (policy.mode if policy else "none")
    ):
        raise ValueError("Provider provenance mismatch")
    provider.validate(audit)
    return audit
