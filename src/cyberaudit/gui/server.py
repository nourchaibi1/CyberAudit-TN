"""Loopback-only desktop bridge. The launch capability stays in the URL fragment."""

from __future__ import annotations

import json
import os
import secrets
import socket
import sqlite3
import sys
import threading
import webbrowser
from base64 import b64encode
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import Field, StrictBool
from starlette.middleware.base import RequestResponseEndpoint

from cyberaudit.checks import REGISTRY
from cyberaudit.evidence.integrity import Frozen, local
from cyberaudit.reporting.translations import messages
from cyberaudit.review import unique
from cyberaudit.risk.engine import Method, Register, Text

from . import (
    assisted,
    core,
    guided,
    inventory,
    profiles,
    questionnaire,
    questionnaire_import,
)
from .store import State, Store, uid
from .workflow import Draft, Info, Key, Lang, Publication, Source, Upload, Workflow

HERE = Path(__file__).parent
LIMIT = 16_100_000


class Settings(Frozen):
    lang: Lang
    source: Source


class Step(Frozen):
    code: Text
    new: StrictBool


class Binding(Frozen):
    pin: Annotated[str, Field(pattern="^[a-f0-9]{64}$")]


class Edit(Frozen):
    factors: assisted.Factors | None = None
    risk: Annotated[str, Field(pattern="^(new|R-[A-F0-9]{12})$")]
    title: Text | None = None
    draft: Draft


class Reference(Frozen):
    key: Key


class Confirm(Reference):
    confirm: Key


class Note(Frozen):
    mapping: Text
    note: Text


class Command(Frozen):
    op: Literal[
        "list",
        "create",
        "open",
        "settings",
        "scan",
        "upload",
        "combine",
        "save",
        "matrix",
        "note",
        "verify",
        "manifest",
        "report",
        "download",
        "delete",
        "backup",
        "restore",
        "shutdown",
        "network_import",
        "local_snapshot",
        "local_preview",
        "asset_edit",
        "profile",
        "answer",
        "answer_group",
        "questionnaire_import",
        "document_import",
        "inventory_export",
        "guide",
    ]
    id: Key | None = None
    revision: int = Field(default=0, ge=0, strict=True)
    data: State = Field(default_factory=dict)


class Backend:
    def __init__(self, root: Path, project: Path):
        self.store = Store(root)
        self.flow = Workflow(self.store, project)
        self.lock = threading.Lock()

    def execute(self, c: Command) -> State:
        with self.lock:
            with self.store.transaction() as db:
                response = self.action(db, c)
            if c.op == "delete" and c.id:
                self.store.remove(c.id)
            return response

    def action(self, db: sqlite3.Connection, c: Command) -> State:
        store = self.store
        flow = self.flow
        op = c.op
        key = c.id
        if op == "settings":
            pref = Settings.model_validate(c.data)
            flow.catalog(pref.source)
            db.execute(
                "INSERT OR REPLACE INTO settings VALUES ('ui',?)",
                (pref.model_dump_json(),),
            )
        if op == "restore":
            choice = Confirm.model_validate(c.data)
            if choice.confirm != choice.key:
                raise ValueError
            store.restore(db, choice.key)
            key = None
        if op == "backup":
            store.backup(db)
        setting = db.execute("SELECT value FROM settings WHERE key='ui'").fetchone()
        pref = (
            Settings.model_validate_json(setting[0])
            if setting
            else Settings(lang="en", source="project")
        )
        a: State | None = store.get(db, key) if key and op != "create" else None
        desktop = bool(a and a.get("desktop"))
        try:
            rules, catalog = flow.catalog(pref.source, desktop)
        except (ValueError, OSError):
            rules, catalog = flow.catalog("none")
            catalog["unavailable"] = True
        if op == "create":
            info = Info.model_validate(c.data)
            a = dict(
                id=uid(),
                revision=0,
                info=info.model_dump(),
                files=[],
                drafts={},
                reviews={},
                pin="",
            )
            store.save(db, a, op)
        elif key and a:
            if (
                op not in ("open", "list", "backup", "settings", "verify", "download")
                and c.revision != a["revision"]
            ):
                raise ValueError("Stale session")
            detail: State = {}
            old_files = len(a["files"])
            if (
                "guide" in a
                and not a["guide"].get("scope")
                and op
                in {
                    "scan",
                    "local_preview",
                    "local_snapshot",
                    "network_import",
                    "upload",
                    "answer",
                    "combine",
                    "profile",
                    "report",
                }
            ):
                raise ValueError("Confirm scope first")
            if op == "download":
                ref = store.find(a, Reference.model_validate(c.data).key)
                return dict(
                    name=ref["name"], body=b64encode(store.read(a, ref["key"])).decode()
                )
            if op == "inventory_export":
                return inventory.export_inventory(store, a, c.data)
            if op == "local_preview":
                if c.data:
                    raise ValueError
                return inventory.preview_local(a)
            if op == "guide":
                detail = guided.move(a, c.data, flow.view(a, rules, pref.lang))
            elif op in ("network_import", "local_snapshot"):
                detail = inventory.record(store, a, op, c.data)
            elif op == "asset_edit":
                detail = inventory.annotate(a, c.data)
            elif op == "profile":
                detail = profiles.save(store, a, c.data, flow.view(a, rules, pref.lang))
            elif op == "answer":
                detail = questionnaire.save(
                    flow,
                    a,
                    c.data,
                    catalog["assessment"],
                    flow.view(a, rules, pref.lang),
                )
            elif op == "answer_group":
                detail = questionnaire.save_group(
                    flow,
                    a,
                    c.data,
                    catalog["assessment"],
                    flow.view(a, rules, pref.lang),
                )
            elif op == "questionnaire_import":
                detail = questionnaire_import.import_answers(
                    flow,
                    a,
                    Upload.model_validate(c.data["upload"]),
                    catalog["assessment"],
                )
            elif op == "document_import":
                detail = questionnaire_import.import_document(
                    flow,
                    a,
                    Upload.model_validate(c.data["upload"]),
                    catalog["assessment"],
                )
            elif op == "delete":
                confirm = Confirm.model_validate(c.data)
                if key != confirm.key or key != confirm.confirm:
                    raise ValueError
                db.execute("DELETE FROM audits WHERE id=?", (key,))
                db.execute("DELETE FROM history WHERE audit=?", (key,))
                a = None
            elif op == "scan":
                step = Step.model_validate(c.data)
                flow.scan(a, step.code, step.new)
                detail = dict(
                    step.model_dump(), status=flow.native(a).native[-1].status
                )
            elif op == "upload":
                upload = Upload.model_validate(c.data)
                if upload.role == "nmap":
                    raise ValueError
                flow.upload(a, upload)
                detail = {"role": upload.role}
                if upload.role in ("ancs", "iso"):
                    rules, catalog = flow.catalog(pref.source)
            elif op == "combine":
                a["pin"] = Binding.model_validate(c.data).pin
                combined = flow.dataset(a, rules)
                a["desktop"] = any(
                    r.provider == "native" and r.version == "1.0.0"
                    for r in combined.rows
                )
            elif op == "matrix":
                method = Method.model_validate(c.data)
                detail = {
                    "before": a.get("method"),
                    "after": method.model_dump(mode="json"),
                }
                a["method"] = detail["after"]
            elif op == "save":
                edit = Edit.model_validate(c.data)
                risk = edit.risk
                if risk == "new":
                    if not edit.title:
                        raise ValueError("Scenario title required")
                    risk = "R-" + uid()[:12].upper()
                    a.setdefault("scenarios", {})[risk] = edit.title
                elif risk not in a.get("scenarios", {}):
                    b = flow.dataset(a, rules)
                    if not any(
                        r.id == risk and r.validation == "awaiting"
                        for r in Register(b).items
                    ):
                        raise ValueError
                life = edit.draft.lifecycle
                if life:
                    if life.asset:
                        asset = a.get("assets", {}).get(life.asset)
                        if not asset or (
                            life.observation
                            and not any(
                                h["ref"] == life.observation for h in asset["history"]
                            )
                        ):
                            raise ValueError("Invalid asset observation")
                    for evidence_key in [*life.evidence, life.observation]:
                        if evidence_key:
                            if store.find(a, evidence_key)["kind"] not in {
                                "audit",
                                "attachment",
                                "csv",
                                "local",
                                "nmap",
                            }:
                                raise ValueError("Expected original evidence")
                            store.read(a, evidence_key)
                prior = a.get("suggestions", {}).get(risk)
                suggestion = None
                if edit.factors:
                    if (
                        edit.factors.decision in ("apply", "modify")
                        and not edit.draft.rationale
                    ):
                        raise ValueError("Explain the selected scores")
                    asset_level = (
                        a.get("assets", {})
                        .get(life.asset if life else None, {})
                        .get("criticality", "unknown")
                    )
                    suggestion = assisted.review(
                        edit.factors,
                        life,
                        Method.model_validate(a.get("method", {})),
                        asset_level,
                        edit.draft.likelihood,
                        edit.draft.impact,
                    )
                    a.setdefault("suggestions", {})[risk] = suggestion
                elif prior:
                    del a["suggestions"][risk]
                previous = a["drafts"].get(risk)
                a["drafts"][risk] = edit.draft.model_dump(mode="json")
                detail = {
                    "risk": risk,
                    "before": previous,
                    "priorSuggestion": prior,
                    "suggestion": suggestion,
                    "after": a["drafts"][risk],
                }
            elif op == "note":
                note = Note.model_validate(c.data)
                if not any(r.link.id == note.mapping for r in rules):
                    raise ValueError
                a["reviews"][note.mapping] = note.note
                detail = note.model_dump()
            elif op == "manifest":
                flow.manifest(a)
            elif op == "report":
                p = Publication.model_validate(c.data)
                flow.publish(a, rules, pref.lang, p)
                detail = {"folder": p.folder, "mode": p.mode}
            if (
                a
                and bool(a.get("desktop")) != desktop
                and not catalog.get("unavailable")
            ):
                rules, catalog = flow.catalog(pref.source, bool(a.get("desktop")))
            if a and op in (
                "guide",
                "network_import",
                "local_snapshot",
                "asset_edit",
                "profile",
                "answer",
                "answer_group",
                "questionnaire_import",
                "document_import",
                "scan",
                "upload",
                "combine",
                "save",
                "matrix",
                "note",
                "report",
                "manifest",
            ):
                guided.changed(a, op, old_files)
                if op == "report" and a.get("guide"):
                    a["guide"]["ready"] = guided.progress(
                        flow.view(a, rules, pref.lang)
                    )["complete"]
                store.save(db, a, op, detail)
        elif op not in ("list", "backup", "settings", "restore"):
            raise ValueError
        result: State = {
            "nmap": inventory.dependency(),
            "settings": pref.model_dump(),
            "catalog": catalog,
            "checks": {
                k: messages(pref.lang).get(k, v.title) for k, v in REGISTRY.items()
            },
            "backups": [
                {
                    "key": p.name,
                    "date": datetime.fromtimestamp(p.stat().st_mtime, UTC).isoformat(),
                }
                for p in sorted(store.copies.iterdir())
                if p.is_dir() and not p.is_symlink() and (p / "complete").is_file()
            ],
            "audits": [],
            "audit": None,
        }
        for (raw,) in db.execute("SELECT state FROM audits ORDER BY updated DESC"):
            obj = json.loads(raw)
            result["audits"].append(
                dict(
                    id=obj["id"],
                    updated=obj["updated"],
                    info=obj["info"],
                    files=len(obj["files"]),
                    step=obj.get("guide", {}).get("step"),
                    complete=bool(
                        obj.get("guide", {}).get("report")
                        and obj["guide"].get("ready")
                        and all(x == "ok" for x in store.check(obj).values())
                    ),
                )
            )
        if a:
            result["audit"] = flow.view(a, rules, pref.lang)
            result["guided"] = guided.progress(result["audit"])
            result["csf"] = dict(
                core=core.CORE,
                functions=core.FUNCTIONS,
                routes=profiles.ROUTES,
                approval="evidence_reference_only",
                options=profiles.candidates(result["audit"]),
            )
            result["history"] = [
                dict(date=stamp, action=action, detail=json.loads(raw))
                for stamp, action, raw in db.execute(
                    "SELECT stamp,action,detail FROM history WHERE audit=? ORDER BY seq DESC",
                    (a["id"],),
                )
            ]
        return result


def application(
    root: Path,
    project: Path,
    port: int,
    token: str,
    stop: Callable[[], None] | None = None,
) -> FastAPI:
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    backend = Backend(root, project)
    host = f"127.0.0.1:{port}"

    @app.middleware("http")
    async def guard(request: Request, call_next: RequestResponseEndpoint) -> Response:
        h = request.headers
        if (
            h.get("host") != host
            or h.get("origin", "http://" + host) != "http://" + host
            or h.get("sec-fetch-site", "none") not in ("none", "same-origin")
        ):
            return Response(status_code=403)
        if request.url.path == "/api":
            if request.method != "POST" or not secrets.compare_digest(
                h.get("x-workspace", "").encode(), token.encode()
            ):
                return Response(status_code=403)
            if h.get("content-type") != "application/json":
                return Response(status_code=415)
            size = h.get("content-length", "")
            if (
                "transfer-encoding" in h
                or not size.isdigit()
                or len(size) > 8
                or int(size) > LIMIT
            ):
                return Response(status_code=413)
            try:
                body = await request.body()
                if len(body) > LIMIT:
                    raise ValueError
                json.loads(body.decode("utf-8"), object_pairs_hook=unique)
            except (ValueError, RecursionError):
                return Response(status_code=400)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                "X-Frame-Options": "DENY",
            }
        )
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError) -> Response:
        return JSONResponse({"error": "invalid"}, status_code=422)

    @app.get("/")
    def index() -> Response:
        return Response((HERE / "index.html").read_bytes(), media_type="text/html")

    @app.get("/ui/{name}")
    def asset(name: str) -> Response:
        if name not in (
            "app.js",
            "app.css",
            "inventory.js",
            "questionnaire.js",
            "lifecycle.js",
            "csf.js",
            "guided.js",
        ):
            return Response(status_code=404)
        return Response(
            (HERE / name).read_bytes(),
            media_type="text/css" if name.endswith(".css") else "text/javascript",
        )

    @app.post("/api")
    def api(c: Command) -> Response:
        if c.op == "shutdown":
            if stop:
                stop()
            return JSONResponse({"closed": True})
        try:
            return JSONResponse(backend.execute(c))
        except (
            ValueError,
            OSError,
            KeyError,
            TypeError,
            sqlite3.Error,
            OverflowError,
            RecursionError,
        ):
            return JSONResponse({"error": "invalid"}, status_code=422)

    return app


def launch(port: int, open_browser: bool) -> None:
    import uvicorn

    root = (
        Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local")
        / "CyberAudit-TN"
        if os.name == "nt"
        else Path.home() / ".cyberaudit-tn"
    )
    local(root)
    token = secrets.token_urlsafe(32)
    with socket.socket() as sock:
        if sys.platform == "win32":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(("127.0.0.1", port))

        def stop() -> None:
            server.should_exit = True

        try:
            app = application(root, Path.cwd(), port, token, stop)
        except sqlite3.Error as exc:
            raise RuntimeError("Local database unavailable") from exc
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=port,
                access_log=False,
                proxy_headers=False,
                server_header=False,
                log_level="warning",
            )
        )
        url = f"http://127.0.0.1:{port}/#" + token
        print("CyberAudit-TN | Private link / Lien privé\n" + url, flush=True)
        if open_browser:
            threading.Timer(0.8, webbrowser.open, args=(url,)).start()
        server.run(sockets=[sock])
