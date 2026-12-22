"""Transactional session snapshots and immutable, individually hashed evidence."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from cyberaudit.evidence.integrity import Fingerprint, digest, local, write_new

State = dict[str, Any]


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def uid() -> str:
    return uuid4().hex


class Store:
    def __init__(self, root: Path):
        self.root = root.absolute()
        self.db = self.root / "workspace.sqlite3"
        self.files = self.root / "files"
        self.copies = self.root / "backups"
        for folder in (self.root, self.files, self.copies):
            local(folder)
            folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        with self.transaction() as con:
            version = con.execute("PRAGMA user_version").fetchone()[0]
            if version > 1:
                raise ValueError("Unsupported schema")
            if version == 0:
                con.execute(
                    "CREATE TABLE audits (id TEXT PRIMARY KEY, revision INTEGER NOT NULL, updated TEXT, state TEXT NOT NULL)"
                )
                con.execute(
                    "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                con.execute(
                    "CREATE TABLE history (seq INTEGER PRIMARY KEY, audit TEXT, stamp TEXT, action TEXT, detail TEXT)"
                )
                con.execute("PRAGMA user_version=1")

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        local(self.db)
        with closing(sqlite3.connect(self.db, timeout=20)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def get(self, db: sqlite3.Connection, key: str) -> State:
        row = db.execute("SELECT state FROM audits WHERE id=?", (key,)).fetchone()
        if row is None:
            raise ValueError
        return dict(json.loads(row[0]))

    def save(
        self, db: sqlite3.Connection, a: State, action: str, detail: State | None = None
    ) -> None:
        a["revision"] += 1
        a["updated"] = now()
        db.execute(
            "INSERT OR REPLACE INTO audits VALUES(?,?,?,?)",
            (a["id"], a["revision"], a["updated"], json.dumps(a)),
        )
        db.execute(
            "INSERT INTO history (audit,stamp,action,detail) VALUES(?,?,?,?)",
            (a["id"], a["updated"], action, json.dumps(detail or {})),
        )

    def path(self, a: State, ref: State) -> Path:
        if not re.fullmatch("[0-9a-f]{32}", a["id"]) or not re.fullmatch(
            "[0-9a-f]{32}", ref["key"]
        ):
            raise ValueError
        if (
            not re.fullmatch(
                r"(?:[A-Za-z0-9_-]+/){0,2}[A-Za-z0-9_-]+\.(?:json|pdf|csv|html|txt|xml)",
                ref["path"].removeprefix("./"),
            )
            or ref["name"] != Path(ref["path"]).name
        ):
            raise ValueError
        path = self.files / str(a["id"]) / str(ref["path"])
        local(path)
        path.absolute().relative_to(self.files / a["id"])
        return path

    def put(
        self, a: State, name: str, body: bytes, kind: str, folder: str = "originals"
    ) -> State:
        ref = {
            "key": uid(),
            "name": name,
            "path": (Path(folder) / name).as_posix(),
            "kind": kind,
            "date": now(),
            **Fingerprint.of(body).model_dump(),
        }
        write_new(self.path(a, ref), body)
        a["files"].append(ref)
        return ref

    def find(self, a: State, key: str) -> State:
        for ref in a["files"]:
            if ref["key"] == key:
                return dict(ref)
        raise ValueError

    def read(self, a: State, key: str) -> bytes:
        ref = self.find(a, key)
        path = self.path(a, ref)
        if path.stat().st_size != ref["size"]:
            raise ValueError("Modified size")
        body = path.read_bytes()
        if Fingerprint.of(body).sha256 != ref["sha256"]:
            raise ValueError("Modified file")
        return body

    def check(self, a: State) -> State:
        result = {}
        for ref in a["files"]:
            try:
                result[ref["key"]] = (
                    "ok"
                    if digest(self.path(a, ref)).sha256 == ref["sha256"]
                    else "modified"
                )
            except (ValueError, OSError):
                result[ref["key"]] = "missing"
        return result

    def backup(self, db: sqlite3.Connection) -> str:
        key = uid()
        dest = self.copies / key
        local(dest)
        dest.mkdir(mode=0o700)
        data: State = {"schema": 1}
        for table in ("audits", "settings", "history"):
            data[table] = db.execute("SELECT * FROM " + table).fetchall()
        for _, _, _, raw in data["audits"]:
            a = json.loads(raw)
            for ref in a["files"]:
                body = self.read(a, ref["key"])
                write_new(dest / ref["key"], body)
        body = json.dumps(data).encode()
        write_new(dest / "snapshot.json", body)
        write_new(dest / "complete", Fingerprint.of(body).sha256.encode())
        return key

    def restore(self, db: sqlite3.Connection, key: str) -> None:
        dest = self.copies / key
        for part in ("complete", "snapshot.json"):
            local(dest / part)
        body = (dest / "snapshot.json").read_bytes()
        if Fingerprint.of(body).sha256 != (dest / "complete").read_text():
            raise ValueError
        data = json.loads(body)
        if data["schema"] != 1:
            raise ValueError
        missing: list[tuple[Path, Path, str]] = []
        for audit, revision, _, raw in data["audits"]:
            a = json.loads(raw)
            if (
                not re.fullmatch("[0-9a-f]{32}", audit)
                or a["id"] != audit
                or revision != a["revision"]
            ):
                raise ValueError
            for ref in a["files"]:
                path = self.path(a, ref)
                src = dest / ref["key"]
                local(src)
                if digest(src).sha256 != ref["sha256"]:
                    raise ValueError
                if path.exists() and digest(path).sha256 != ref["sha256"]:
                    raise ValueError("Would overwrite modified evidence")
                if not path.exists():
                    missing.append((path, src, ref["sha256"]))
        # Validate every backup member and destination before restoring any file.
        for path, src, expected in missing:
            body = src.read_bytes()
            if Fingerprint.of(body).sha256 != expected:
                raise ValueError
            write_new(path, body)
        db.execute("DELETE FROM settings")
        db.executemany("INSERT INTO settings VALUES (?,?)", data["settings"])
        for audit, revision, _, raw in data["audits"]:
            current = db.execute(
                "SELECT revision FROM audits WHERE id=?", (audit,)
            ).fetchone()
            a = json.loads(raw)
            a["revision"] = max(revision, current[0] if current else 0)
            if not current:
                db.executemany(
                    "INSERT INTO history (audit,stamp,action,detail) VALUES (?,?,?,?)",
                    [x[1:] for x in data["history"] if x[1] == audit],
                )
            self.save(db, a, "restore", {"backup": key})

    def remove(self, key: str) -> None:
        folder = self.files / key
        local(folder)
        if folder.parent != self.files or not folder.is_dir():
            return
        for path in folder.rglob("*"):
            local(path)
        shutil.rmtree(folder)
