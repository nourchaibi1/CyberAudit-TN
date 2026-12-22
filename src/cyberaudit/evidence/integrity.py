"""Unsigned byte-level evidence manifests, rooted beside the manifest file."""

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Literal, Self
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    field_validator,
    model_validator,
)

from cyberaudit.review import unique

Kind = Literal[
    "audit",
    "mapping",
    "html",
    "pdf",
    "csv",
    "scope",
    "unified",
    "risk",
    "decisions",
    "txt",
    "xml",
    "json",
]


def reserved(name: str) -> bool:
    """Reject device names consistently on Windows and POSIX."""
    return bool(
        re.fullmatch(
            r"(?i)(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³])",
            name.partition(".")[0].rstrip(),
        )
    )


class Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Fingerprint(Frozen):
    """Digest and byte count of the same stream."""

    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    size: StrictInt = Field(ge=0)

    @classmethod
    def of(cls, data: bytes) -> Self:
        return cls(sha256=hashlib.sha256(data).hexdigest(), size=len(data))


class Entry(Fingerprint):
    filename: str = Field(min_length=1, max_length=1024)
    evidence_type: Kind

    @model_validator(mode="after")
    def local_name(self) -> Self:
        parts = self.filename.split("/")
        if (
            any(
                s in ("", ".", "..") or s.endswith((" ", ".")) or reserved(s)
                for s in parts
            )
            or any(ch in self.filename for ch in ("\\", ":"))
            or not self.filename.isprintable()
        ):
            raise ValueError("Unsafe file name")
        if Path(self.filename).suffix.lower() != extension(self.evidence_type):
            raise ValueError("Wrong file type")
        return self


def extension(kind: Kind) -> str:
    return (
        ".json"
        if kind in ("audit", "mapping", "scope", "unified", "risk", "decisions")
        else "." + kind
    )


class Manifest(Frozen):
    """Metadata applies to every entry in this single-session snapshot."""

    schema_version: Literal["1"] = "1"
    algorithm: Literal["SHA-256"] = "SHA-256"
    session_id: UUID
    created_at: AwareDatetime
    app_version: str = Field(min_length=1, max_length=80)
    files: tuple[Entry, ...] = Field(min_length=1, max_length=100)

    @field_validator("created_at")
    @classmethod
    def utc(cls, value: datetime) -> datetime:
        if value.utcoffset() != UTC.utcoffset(None):
            raise ValueError("UTC required")
        return value

    @model_validator(mode="after")
    def distinct(self) -> Self:
        if len({e.filename.casefold() for e in self.files}) != len(self.files):
            raise ValueError("Duplicate path")
        return self


def local(path: Path) -> None:
    """Reject network paths, path traversal, device aliases and linked parents."""
    if (
        path.anchor.startswith(("//", "\\\\"))
        or ".." in path.parts
        or ":" in str(path)[len(path.anchor) :]
        or not str(path).isprintable()
    ):
        raise ValueError("Use local paths")
    for part in (path, *path.parents):
        if (
            part.is_symlink()
            or Path(os.path.realpath(part)) != part.absolute()
            or reserved(part.name)
        ):
            raise ValueError("Linked or reserved path")


def digest(path: Path) -> Fingerprint:
    local(path)
    if not path.exists():
        raise FileNotFoundError
    if not path.is_file():
        raise ValueError("Not a file")
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            h.update(chunk)
    return Fingerprint(sha256=h.hexdigest(), size=size)


def json_source(path: Path) -> tuple[object, Fingerprint]:
    """Parse and fingerprint identical bytes including any BOM and newlines."""
    local(path)
    if path.suffix.lower() != ".json" or not path.is_file():
        raise ValueError("Expected JSON")
    with path.open("rb") as stream:
        body = stream.read(2_000_001)
    if len(body) > 2_000_000:
        raise ValueError("JSON too large")
    return json.loads(
        body.decode("utf-8-sig"), object_pairs_hook=unique
    ), Fingerprint.of(body)


def write_new(path: Path, body: bytes) -> None:
    local(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(
        path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)
    ) as stream:
        stream.write(body)


def name_for(manifest: Path, path: Path) -> str:
    local(path)
    return path.absolute().relative_to(manifest.absolute().parent).as_posix()


def build(
    path: Path, session: str, records: list[tuple[Path, Kind, Fingerprint]]
) -> Manifest:
    local(path)
    if path.suffix.lower() != ".json" or path.exists():
        raise ValueError("Choose an unused JSON manifest")
    entries = []
    for file, kind, fp in records:
        if file.absolute() == path.absolute():
            raise ValueError("Manifest cannot list itself")
        entries.append(
            Entry(
                filename=name_for(path, file),
                evidence_type=kind,
                sha256=fp.sha256,
                size=fp.size,
            )
        )
    return Manifest(
        session_id=UUID(session),
        created_at=datetime.now(UTC),
        app_version=version("cyberaudit-tn"),
        files=tuple(entries),
    )


def read_manifest(path: Path) -> Manifest:
    m = Manifest.model_validate(json_source(path)[0])
    for entry in m.files:
        target = path.parent / entry.filename
        local(target)
        if target.absolute() == path.absolute():
            raise ValueError("Manifest cannot list itself")
    return m


def compare(
    path: Path, session: str, sources: list[tuple[Path, Kind, Fingerprint]]
) -> None:
    """Check only the inputs being rendered against an operator-selected baseline."""
    manifest = read_manifest(path)
    if manifest.session_id != UUID(session):
        raise ValueError("Wrong session")
    for source, kind, value in sources:
        if not any(
            e.filename == name_for(path, source)
            and e.evidence_type == kind
            and e.size == value.size
            and e.sha256 == value.sha256
            for e in manifest.files
        ):
            raise ValueError("No matching trusted input")
