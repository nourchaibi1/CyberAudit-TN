"""Use existing validation, checks and reports for the desktop workspace."""

from __future__ import annotations

import base64
import json
from collections import Counter
from dataclasses import asdict
from datetime import date
from pathlib import Path
from typing import Annotated, ClassVar, Literal, Self
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from cyberaudit.checks import REGISTRY, CheckResult
from cyberaudit.compliance import NativeReport, load_catalog, map_results
from cyberaudit.core.platform import detect
from cyberaudit.core.windows import run_probe
from cyberaudit.evidence.integrity import (
    Fingerprint,
    Frozen,
    Kind,
    build,
    digest,
    local,
)
from cyberaudit.evidence.redaction import Policy
from cyberaudit.integrations.dependency import inspect_distribution
from cyberaudit.integrations.registry import ingest_file
from cyberaudit.models import Audit, Finding, Status
from cyberaudit.review import unique
from cyberaudit.risk.engine import Decision, Dimension, Register, Review, Text
from cyberaudit.unified import annex
from cyberaudit.unified.assemble import DOMAINS, Records, assemble, conflicts, sanitize
from cyberaudit.unified.frameworks import Rule, inventory, map_session
from cyberaudit.unified.models import Dataset, Observation, Scope
from cyberaudit.unified.presentation import View, render

from .store import State, Store, uid

Key = Annotated[str, Field(pattern="^[a-f0-9]{32}$")]
Lang = Literal["en", "fr"]
Folder = Annotated[str, Field(pattern="^[A-Za-z0-9_-]{1,50}$")]
Source = Literal["project", "private", "none"]
PDF_NAMES = {
    "ancs": "ancs/ANCS_Referentiel_Audit_v3.1.pdf",
    "iso": "iso/ISO27001-2022.pdf",
}


class Info(Frozen):
    organization: Text
    auditor: Text
    asset: Text
    scope: Text
    authorized: Literal[True]
    simulated: StrictBool = False


class Upload(Frozen):
    role: Literal["native", "csv", "scope", "attachment", "ancs", "iso"]
    name: Annotated[str, Field(pattern=r"^[^/\\:\x00-\x1f]{1,180}$")]
    content: str
    encoding: Literal["auto", "cp1252"] = "auto"

    def decode(self) -> tuple[bytes, str]:
        body = base64.b64decode(self.content, validate=True)
        suffix = Path(self.name).suffix.lower()
        wanted = {
            "csv": (".csv",),
            "scope": (".json",),
            "native": (".json",),
            "attachment": (".txt", ".json", ".csv", ".pdf"),
            "ancs": (".pdf",),
            "iso": (".pdf",),
        }
        if suffix not in wanted[self.role] or not 0 < len(body) <= (
            12_000_000 if suffix == ".pdf" else 2_000_000
        ):
            raise ValueError
        if suffix == ".pdf" and (
            not body.startswith(b"%PDF-") or b"%%EOF" not in body[-2048:]
        ):
            raise ValueError
        if suffix == ".json":
            json.loads(body.decode("utf-8-sig"), object_pairs_hook=unique)
        if suffix == ".txt":
            body.decode("utf-8-sig")
        if (
            suffix in (".txt", ".csv")
            and b"\x00" in body
            and not body.startswith((b"\xff\xfe", b"\xfe\xff"))
        ):
            raise ValueError
        return body, suffix


class Draft(Frozen):
    likelihood: Dimension | None = None
    impact: Dimension | None = None
    rationale: Text | None = None
    notes: Text | None = None
    owner: Text | None = None
    target: Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$")] | None = None
    confidence: Literal["limited", "qualified", "observed"] | None = None
    treatment: Literal["mitigate", "accept", "avoid", "transfer", "pending_review"] = (
        "pending_review"
    )
    validation: Literal["validated", "provisional"] = "provisional"
    progress: Literal["open", "in_progress", "pending_verification", "closed"] = "open"

    @model_validator(mode="after")
    def valid(self) -> Self:
        if self.target:
            date.fromisoformat(self.target)
        self.decision()
        return self

    def decision(self) -> Decision:
        data = self.model_dump()
        if not (self.likelihood and self.impact and self.rationale):
            data.update(likelihood=None, impact=None)
        return Decision.model_validate(data)


class Publication(Frozen):
    folder: Folder = "Reports"
    mode: Literal["none", "strict", "targeted"] = "strict"
    terms: tuple[Text, ...] = Field(default=(), max_length=128)
    sections: frozenset[Literal["technical", "risk", "mapping"]] = Field(min_length=1)
    formats: frozenset[Literal["html", "pdf", "json", "csv"]] = Field(min_length=1)


class NativeOnly(Dataset):
    providers: ClassVar[frozenset[str]] = frozenset({"native"})
    rows: tuple[Observation, ...] = Field(min_length=1)


def native_data(a: State, n: NativeReport, sha: str) -> Dataset:
    map_results(n.model_dump(mode="json"), load_catalog(), {})
    session = str(n.session.id)
    rows = tuple(
        Observation(
            uid=f"{session}:native:{r.check_id}",
            provider="native",
            version="1.0.0",
            control=r.check_id,
            asset=a["id"],
            profile=a["id"],
            session=session,
            scope="windows-device",
            collected=r.collected_at,
            time_basis="observation",
            domain=DOMAINS[r.check_id],
            name=REGISTRY[r.check_id].title,
            verdict=r.status,
            normalized=r.status,
            status=r.status,
            expected=r.expected,
            observed=r.observed,
            source=sha,
            priority=r.status in ("FAIL", "PARTIAL"),
        )
        for r in n.native
    )
    return NativeOnly(
        session=session,
        asset=a["id"],
        profile=a["id"],
        start=n.session.started_at,
        end=max(r.collected for r in rows),
        simulated=n.session.simulated,
        language_warning=False,
        baseline="0" * 64,
        adapter="",
        redaction="none",
        fingerprints={"native": sha},
        rows=rows,
    )


class Workflow:
    def __init__(self, store: Store, project: Path):
        self.store = store
        self.project = project
        self.private = store.root / "sources"

    def catalog(
        self, source: Source, desktop: bool = False
    ) -> tuple[list[Rule], State]:
        root = {
            "project": self.project / "docs/sources",
            "private": self.private,
            "none": None,
        }[source]
        rules, _ = inventory(root, desktop=desktop)
        sources = {}
        integrity = {}
        expected = {"ancs": load_catalog().source.sha256, "iso": annex.SOURCE}
        for key, name in PDF_NAMES.items():
            path = root / name if root else None
            if path:
                local(path)
            sources[key] = bool(path and path.is_file())
            integrity[key] = "absent"
            if path and sources[key]:
                integrity[key] = (
                    "ok" if digest(path).sha256 == expected[key] else "mismatch"
                )
        try:
            inspect_distribution(self.project / "third-party/HardeningKitty")
        except FileNotFoundError:
            dependency = "absent"
        except (OSError, ValueError):
            dependency = "mismatch"
        else:
            dependency = "ok"
        return rules, dict(
            sources=sources,
            integrity=integrity,
            expected=expected,
            desktop=desktop,
            dependency=dependency,
            rules=[
                dict(control=r.control, provider=r.provider, **r.link.model_dump())
                for r in rules
            ],
        )

    def path(self, a: State, role: str) -> Path:
        ref = self.store.find(a, a[role])
        self.store.read(a, ref["key"])
        return self.store.path(a, ref)

    def native(self, a: State) -> NativeReport:
        return NativeReport.model_validate_json(
            self.store.read(a, a["native"]).decode("utf-8-sig")
        )

    def scan(self, a: State, code: str, new: bool) -> None:
        if a["info"]["simulated"] or code not in REGISTRY:
            raise ValueError
        if new:
            env = detect()
            if env.system != "Windows":
                raise ValueError
            session = Audit(environment=env, simulated=False)
            results: tuple[CheckResult, ...] = ()
        else:
            n = self.native(a)
            if not a.get("collected") or a.get("pin"):
                raise ValueError
            session = n.session
            results = n.native
        if any(r.check_id == code for r in results):
            raise ValueError
        results = (*results, REGISTRY[code].run(run_probe, "Windows"))
        report = NativeReport(
            session=session,
            runtime=(
                Finding(check_id="platform", status=Status.PASS),
                Finding(check_id="python-version", status=Status.NOT_ASSESSED),
            ),
            native=results,
            summary=dict(Counter(x.status for x in results)),
        )
        self.set_native(a, report.model_dump_json().encode(), True)

    def set_native(self, a: State, body: bytes, collected: bool) -> None:
        obj = json.loads(body.decode("utf-8-sig"), object_pairs_hook=unique)
        map_results(obj, load_catalog(), {})
        n = NativeReport.model_validate(obj)
        if n.session.simulated != a["info"]["simulated"] or not n.native:
            raise ValueError
        native_data(a, n, Fingerprint.of(body).sha256)
        ref = self.store.put(a, "native-" + uid() + ".json", body, "audit")
        a.update(native=ref["key"], collected=collected, pin="", desktop=True)

    def upload(self, a: State, u: Upload) -> None:
        body, suffix = u.decode()
        if u.role in PDF_NAMES:
            from cyberaudit.evidence.integrity import write_new

            expected = annex.SOURCE if u.role == "iso" else load_catalog().source.sha256
            if Fingerprint.of(body).sha256 != expected:
                raise ValueError
            write_new(self.private / PDF_NAMES[u.role], body)
            return
        if u.role == "native":
            self.set_native(a, body, False)
            a["files"][-1]["original_name"] = u.name
            return
        if u.role == "scope":
            scope = Scope.model_validate_json(body.decode("utf-8-sig"))
            if scope.native.simulated != a["info"]["simulated"]:
                raise ValueError
        ref = self.store.put(a, u.role + "-" + uid() + suffix, body, u.role)
        ref["original_name"] = u.name
        if u.role == "csv":
            a["encoding"] = u.encoding
            try:
                ingest_file(
                    "hardeningkitty",
                    self.store.path(a, ref),
                    encoding=u.encoding,
                    simulated=a["info"]["simulated"],
                )
            except (OSError, ValueError):
                self.store.path(a, ref).unlink()
                raise
        if u.role != "attachment":
            a[u.role] = ref["key"]
            a["pin"] = ""
            a["desktop"] = True

    def dataset(self, a: State, rules: list[Rule]) -> Dataset:
        if a.get("pin"):
            data, _ = assemble(
                self.path(a, "scope"),
                a["pin"],
                self.path(a, "native"),
                self.path(a, "csv"),
            )
        else:
            data = native_data(
                a, self.native(a), self.store.find(a, a["native"])["sha256"]
            )
        return map_session(data, rules)

    def review(self, a: State, b: Dataset) -> Review:
        return Review(
            session=b.session,
            decisions={
                item.id: Draft.model_validate(a["drafts"][item.id]).decision()
                for item in Register(b).items
                if item.id in a["drafts"]
            },
        )

    def view(self, a: State, rules: list[Rule], lang: Lang) -> State:
        state: State = {
            **a,
            "rows": [],
            "preview": [],
            "risks": [],
            "integrity": self.store.check(a),
        }
        if a.get("csv") and state["integrity"][a["csv"]] == "ok":
            imported = ingest_file(
                "hardeningkitty",
                self.path(a, "csv"),
                encoding=a["encoding"],
                simulated=a["info"]["simulated"],
            )
            groups = conflicts(imported.findings)
            state["preview"] = [
                dict(
                    **r.model_dump(exclude={"original"}),
                    conflict=groups.get(r.finding_id, ""),
                )
                for r in imported.findings
            ]
        if a.get("native") and all(
            state["integrity"][a[k]] == "ok"
            for k in (("native", "csv", "scope") if a.get("pin") else ("native",))
        ):
            b = self.dataset(a, rules)
            v = View(b, lang, Register(b, self.review(a, b)))
            state.update(
                rows=[r.model_dump(mode="json") for r in b.rows],
                risks=[asdict(e) for e in v.risk.entries],
                scales=v.risk.ranges,
                labels=v.risk.t,
                session=b.session,
            )
        return state

    def publish(self, a: State, rules: list[Rule], lang: Lang, p: Publication) -> None:
        data = self.dataset(a, rules)
        review = self.review(a, data)
        if p.mode != "none":
            data = sanitize(data, Policy(mode=p.mode, literals=p.terms))
        v = View(data, lang, Register(data, review))
        files = {}
        if p.formats & {"html", "pdf"}:
            files.update(
                {
                    k: x
                    for k, x in render(data, lang, review, p.sections).items()
                    if k.split(".")[-1] in p.formats
                }
            )
        if "json" in p.formats:
            files["assessment.json"] = data.model_dump_json(indent=2).encode()
            files["register.json"] = v.risk.export(data, "json")
        if "csv" in p.formats:
            files["register.csv"] = v.risk.export(data, "csv")
        folder = p.folder + "/" + p.mode + "-" + uid()[:12]
        for name, content in files.items():
            self.store.put(a, name, content, "report", folder)
        self.manifest(a, folder)

    def manifest(self, a: State, folder: str = "") -> None:
        records: Records = []
        kinds: dict[str, Kind] = {
            ".txt": "txt",
            ".pdf": "pdf",
            ".csv": "csv",
            ".json": "json",
            ".html": "html",
        }
        for ref in a["files"]:
            if folder and not ref["path"].startswith(folder + "/"):
                continue
            self.store.read(a, ref["key"])
            records.append(
                (
                    self.store.path(a, ref),
                    "audit"
                    if ref["kind"] == "audit"
                    else kinds[Path(ref["name"]).suffix],
                    Fingerprint(sha256=ref["sha256"], size=ref["size"]),
                )
            )
        if not records:
            raise ValueError
        name = "manifest-" + uid() + ".json"
        path = self.store.files / a["id"] / name
        m = build(path, str(UUID(a["id"])), records)
        self.store.put(
            a, name, m.model_dump_json(indent=2).encode(), "manifest", folder="."
        )
