from typing import Protocol

from cyberaudit.evidence.redaction import Policy

from .models import Assessment


class Provider(Protocol):
    name: str
    version: str
    platforms: tuple[str, ...]
    formats: tuple[str, ...]
    max_bytes: int
    source: str
    limitations: str

    def validate(self, audit: Assessment) -> None: ...

    def for_report(self, audit: Assessment) -> Assessment: ...

    def parse(
        self, data: bytes, encoding: str, policy: Policy | None, simulated: bool
    ) -> Assessment: ...
