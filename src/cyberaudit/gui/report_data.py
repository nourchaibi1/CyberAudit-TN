"""One allow-listed, disclosure-filtered snapshot shared by all report writers."""

from __future__ import annotations

import csv
import json
from collections import Counter
from io import StringIO
from typing import TYPE_CHECKING, Any

from cyberaudit.evidence.redaction import MASK, Policy
from cyberaudit.reporting.translations import messages
from cyberaudit.risk.engine import Method

from .assessment import catalog
from .core import CORE
from .guided import progress
from .profiles import candidates, supported
from .store import State, now

if TYPE_CHECKING:
    from .workflow import Publication


def snapshot(a: State, p: Publication, lang: str = "en") -> State:
    native_labels = messages("fr" if lang == "fr" else "en")
    policy = None if p.mode == "none" else Policy(mode=p.mode, literals=p.terms)

    def clean(value: Any, private: bool = False) -> str:
        text = str(value or "")
        if not text or not policy:
            return text
        return MASK if private else policy.clean(text)

    info = a["info"]
    sections = p.sections
    checks = a["integrity"]
    method = Method.model_validate(a.get("method", {}))
    out: State = dict(
        generated=now(),
        simulated=info["simulated"],
        redaction=p.mode,
        sections=sorted(sections),
    )
    scope = a.get("guide", {}).get("scope")
    if scope:
        state = progress(a)
        visual_states = [
            state["states"][0],
            state["states"][1],
            state["states"][3],
            state["states"][2],
            *state["states"][4:6],
        ]
        pending = [str(i) for i, v in enumerate(visual_states, 1) if v == "pending"]
        skipped = [str(i) for i, v in enumerate(visual_states, 1) if v == "skipped"]
        limits = []
        for code in ("en", "fr"):
            fr = code == "fr"
            parts = [
                ("Audit incomplet" if fr else "Incomplete audit")
                if pending
                else (
                    "Étapes applicables terminées"
                    if fr
                    else "Applicable steps complete"
                )
            ]
            if pending:
                parts.append(
                    ("Étapes en attente " if fr else "Pending steps ")
                    + ", ".join(pending)
                )
            if skipped:
                parts.append(
                    ("Étapes exclues " if fr else "Skipped steps ") + ", ".join(skipped)
                )
            if state["missing"] and state["states"][1] != "skipped":
                parts.append(
                    ("Preuves manquantes " if fr else "Missing evidence ")
                    + ", ".join(state["missing"])
                )
            if state["damaged"]:
                parts.append(
                    ("Preuves à vérifier " if fr else "Verify evidence ")
                    + str(state["damaged"])
                )
            if visual_states[3] == "pending":
                parts.append(
                    ("Contrôles en attente " if fr else "Pending controls ")
                    + str(list(state["decisions"].values()).count(False))
                )
            if state["risks"]:
                parts.append(
                    ("Risques à valider " if fr else "Unvalidated risks ")
                    + str(len(state["risks"]))
                )
            if state["actions"]:
                parts.append(
                    ("Actions en attente " if fr else "Pending actions ")
                    + str(len(state["actions"]))
                )
            limits.append(" · ".join(parts))
        out["workflow"] = [
            dict(
                topic=limits,
                framework=", ".join(
                    {
                        "ancs": "ANCS v3.1",
                        "iso": "ISO/IEC 27002:2022",
                        "nist": "NIST CSF 2.0",
                    }[fw]
                    for fw in scope["frameworks"]
                ),
            )
        ]
    files = {
        f["key"]: f
        for f in a["files"]
        if f["kind"] in {"audit", "scope", "csv", "attachment", "nmap", "local"}
    }
    ids = {k: f"E{i:03}" for i, k in enumerate(files, 1)}
    assets = a.get("assets", {})
    aids = {k: f"A{i:03}" for i, k in enumerate(assets, 1)}

    def refs(keys: list[str]) -> list[str]:
        return [ids.get(k, "?") for k in keys]

    def intact(keys: list[str]) -> bool:
        return all(k in files and checks.get(k) == "ok" for k in keys)

    if "integrity" in sections:
        out["evidence"] = [
            dict(
                id=ids[k],
                source=f["kind"],
                recorded=f["date"],
                sha256=f["sha256"],
                integrity=checks.get(k, "missing"),
                size=f["size"],
            )
            for k, f in files.items()
        ]

    rows = list(a["rows"])
    if not any(r["provider"] == "hardeningkitty" for r in rows):
        rows.extend(
            dict(x, uid=x["finding_id"], links=[], unpaired=True) for x in a["preview"]
        )
    findings: dict[str, str] = {}
    technical: list[State] = []
    for r in rows:
        if r.get("duplicate_of") or r["uid"] in findings:
            continue
        identifier = f"F{len(findings) + 1:03}"
        findings[r["uid"]] = identifier
        src = "native" if r["provider"] == "native" else "csv"
        technical.append(
            dict(
                id=identifier,
                source="Windows" if src == "native" else "HardeningKitty",
                control=clean(r["control"])
                if src == "csv" and not r["control"].isdigit()
                else r["control"],
                finding=clean(r["name"])
                if src == "csv"
                else native_labels.get(r["control"], r["name"]),
                status=r["status"].upper(),
                observed=clean(r["observed"]),
                expected=clean(r["expected"]),
                collected=clean(r["collected"])
                if r.get("unpaired")
                else r["collected"],
                recommendation=clean(r["recommendation"]),
                limitations=[clean(x) for x in r.get("limitations", [])],
                paired=False if r.get("unpaired") else None,
                conflict=bool(r.get("conflict")),
                evidence=ids.get(a.get(src, ""), ""),
            )
        )
    if "technical" in sections:
        out["technical"] = technical
        local_ref = a.get("local_ref")
        out["interfaces"] = [
            dict(
                name=clean(n["name"]),
                connected=n["connected"],
                mac=clean(n["mac"], True),
                ips=[clean(x, True) for x in n["ips"]],
                gateway=[clean(x, True) for x in n["gateway"]],
                dns=[clean(x, True) for x in n["dns"]],
                evidence=ids.get(local_ref, ""),
            )
            for n in a.get("interfaces", [])
            if checks.get(local_ref) == "ok"
        ]
        out["observations"] = [
            dict(
                asset=aids[k],
                source=h["source"],
                observed=h["observed"],
                status=h["status"],
                hostname=clean(h["hostname"], True),
                ips=[clean(x, True) for x in h["ips"]],
                mac=clean(h["mac"], True),
                evidence=ids[h["ref"]],
            )
            for k, item in assets.items()
            for h in item["history"]
            if intact([h["ref"]])
        ]
    if "inventory" in sections:
        out["assets"] = []
        for k, item in assets.items():
            history = [h for h in item["history"] if intact([h["ref"]])]
            last = history[-1] if history else {}
            out["assets"].append(
                dict(
                    id=aids[k],
                    device=clean(item["device"]),
                    criticality=item["criticality"],
                    owner=clean(item["owner"], True),
                    hostname=clean(last.get("hostname"), True),
                    ips=[clean(x, True) for x in last.get("ips", [])],
                    mac=clean(last.get("mac"), True),
                    observed=last.get("observed"),
                    evidence=refs([h["ref"] for h in history]),
                    integrity="ok"
                    if len(history) == len(item["history"])
                    else "review",
                )
            )
    if "iso27001" in sections:
        out["iso27001"] = [
            dict(
                id=findings[r["uid"]],
                ref=link["ref"],
                verified=link["verified"],
                pages=link["pages"],
            )
            for r in rows
            if r["uid"] in findings
            for link in r["links"]
            if link["framework"] == "ISO"
        ]
    if "nist" in sections:
        out["nist"] = []
        options = candidates(a)
        for ref, item in CORE.items():
            if scope and (
                "nist" not in scope["frameworks"]
                or scope["outcomes"]
                and ref not in scope["outcomes"]
            ):
                continue
            profile = a.get("profiles", {}).get(ref, {})
            sources = profile.get("evidence", [])
            valid = supported(profile, a, options) and intact(sources)
            out["nist"].append(
                dict(
                    id=ref,
                    topic=item["topic"],
                    source=item["source"],
                    status=profile.get("status", "pending"),
                    comparison=profile.get("comparison", "unknown"),
                    priority=profile.get("priority", ""),
                    due=profile.get("due"),
                    evidence=refs(sources),
                    intact=valid
                    if sources or profile.get("links") or not valid
                    else None,
                    routes=sorted(
                        {x.split("/")[0] for x in profile.get("links", []) if valid}
                    ),
                    **{
                        k: clean(profile.get(k), True)
                        for k in ("scope", "current", "target", "improvement", "owner")
                    },
                )
            )
    if "mapping" in sections:
        from .questionnaire import suggest as suggest_answer

        out["assessments"] = []
        out["coverage"] = []
        out["missing_evidence"] = []
        controls = catalog(published=True)["controls"]
        for fw, label in (("ancs", "ANCS v3.1"), ("iso", "ISO/IEC 27002:2022")):
            for c in controls:
                ref = c["ref"]
                if scope and (
                    fw not in scope["frameworks"]
                    or scope["controls"]
                    and ref not in scope["controls"]
                ):
                    continue
                answer = a.get("answers", {}).get(f"{fw}:{ref}", {})
                imported = a.get("imports", {}).get(f"{fw}:{ref}", {})
                keys = answer.get("evidence", [])
                ok = bool(keys) and intact(keys)
                final = bool(
                    answer.get("final")
                    and (
                        answer.get("status") == "na"
                        and answer.get("justification")
                        and (not keys or ok)
                        or ok
                    )
                )
                links = [
                    link
                    for link in c["links"]
                    if fw in link.get("approvedReferences", {})
                ]
                legacy = [
                    link
                    for r in rows
                    for link in r["links"]
                    if fw == "ancs"
                    and link["framework"] == "ANCS"
                    and link["ref"] == ref
                ]
                base_suggestion = suggest_answer(a, {"controls": controls}, fw, ref)
                technical_rows = [
                    row
                    for row in a["rows"]
                    if any(
                        finding["name"] == row["name"]
                        and finding["source"] == row["provider"]
                        and finding["collected"] == row["collected"]
                        for finding in base_suggestion["findings"]
                    )
                ]
                conditional = base_suggestion["conditional"]
                suggested_status = base_suggestion["status"]
                if suggested_status == "unassessed" and imported and not conditional:
                    suggested_status = imported.get("status", "unassessed")
                source_keys = base_suggestion["evidence"]
                proposed_evidence = list(
                    dict.fromkeys([*source_keys, *imported.get("evidence", [])])
                )
                sufficiency = (
                    "conditional"
                    if conditional and technical_rows
                    else "limited"
                    if technical_rows
                    else "imported_unreviewed"
                    if imported
                    else "insufficient"
                )
                suggestion = dict(
                    status=suggested_status,
                    source="imported_questionnaire"
                    if imported and not technical_rows
                    else "technical_evidence",
                    sufficiency=sufficiency,
                    evidence=refs(proposed_evidence),
                    findings=[
                        dict(
                            name=clean(row["name"]),
                            status=row["status"],
                            source=row["provider"],
                            collected=row["collected"],
                        )
                        for row in technical_rows
                    ],
                    limitations=[
                        clean(link["limit"][int(lang == "fr")]) for link in links
                    ],
                    documents=[
                        dict(
                            evidence=ids.get(item["file"], ""),
                            excerpt=clean(item["excerpt"]),
                            terms=item["terms"],
                        )
                        for item in a.get("documentSuggestions", {}).get(ref, [])
                        if item.get("file") in ids and checks.get(item["file"]) == "ok"
                    ],
                    conditional=conditional,
                    conflict=base_suggestion["conflict"],
                    auditor_validated=False,
                )
                out["assessments"].append(
                    dict(
                        framework=label,
                        ref=ref,
                        category=ref[0],
                        topic=c["summary"],
                        page=c[fw],
                        status=answer["status"] if final else "unassessed",
                        draft=answer.get("status", imported.get("status"))
                        if not final
                        else None,
                        justification=clean(
                            answer.get(
                                "justification", imported.get("justification", "")
                            )
                        ),
                        notes=clean(
                            answer.get("notes", imported.get("notes", "")), True
                        ),
                        recommendation=clean(
                            answer.get(
                                "recommendation", imported.get("recommendation", "")
                            )
                        ),
                        evidence=refs(keys),
                        integrity=("ok" if ok else "review") if keys else "",
                        review_state="validated"
                        if final
                        else "verification_requested"
                        if answer.get("verification_requested")
                        else "conflicting"
                        if imported.get("conflict")
                        else "unreviewed",
                        imported=bool(imported),
                        verification_requested=bool(
                            answer.get("verification_requested")
                        ),
                        import_scope=clean(imported.get("audit_scope", "")),
                        import_version=clean(imported.get("framework_version", "")),
                        import_date=imported.get("assessment_date", ""),
                        suggestion=suggestion,
                        risk=answer.get("risk", "") if "risk" in sections else "",
                        approved=[
                            link["approvedReferences"][fw]
                            for link in links
                            if fw in link["approvedReferences"]
                        ],
                        conditional=[
                            link["source"] for link in links if link.get("condition")
                        ],
                        verified=sorted(
                            {link["id"] for link in legacy if link["verified"]}
                        ),
                        available=[
                            link["source"]
                            for link in links
                            if link["source"] in a["availableSources"]
                        ],
                        mapped=bool(links or legacy or fw == "ancs" and c["links"]),
                    )
                )
                for link in links:
                    if link["source"] not in a["availableSources"] or link.get(
                        "condition"
                    ):
                        out["missing_evidence"].append(
                            dict(
                                framework=label,
                                ref=ref,
                                audit_scope=clean(info["scope"]),
                                topic=c["summary"],
                                source=link["source"],
                                mapping=link.get("relevance", "supporting"),
                                conditional=bool(link.get("condition")),
                                source_available=link["source"]
                                in a["availableSources"],
                                condition=clean(link["condition"][int(lang == "fr")])
                                if link.get("condition")
                                else "",
                                integrity="not available",
                            )
                        )
            for category in "5678":
                subset = [
                    x
                    for x in out["assessments"]
                    if x["framework"] == label and x["category"] == category
                ]
                if scope and not subset:
                    continue
                out["coverage"].append(
                    dict(
                        framework=label,
                        category=category,
                        total=len(subset),
                        mapped=sum(x["mapped"] for x in subset),
                        available=sum(bool(x["available"]) for x in subset),
                        **Counter(x["status"] for x in subset),
                    )
                )
        if a.get("importIssues"):
            out["import_issues"] = [
                {"row": clean(item.get("row")), "issue": clean(item.get("issue"))}
                for item in a["importIssues"]
            ]

    register: list[State] = []
    for r in a["risks"]:
        if r["validation"] == "evidence":
            continue
        draft = a["drafts"].get(r["id"], {})
        life = draft.get("lifecycle") or {}
        keys = list(life.get("evidence", []))
        if life.get("observation"):
            keys.append(life["observation"])
        ok = intact(keys)
        title = clean(r["finding"])
        risk = dict(
            id=r["id"],
            finding=title,
            source=findings.get(r.get("evidence_id", ""), ""),
            **{
                k: r.get(k)
                for k in (
                    "likelihood",
                    "impact",
                    "score",
                    "severity",
                    "validation",
                    "treatment",
                    "target",
                    "progress",
                )
            },
            owner=clean(r.get("owner"), True),
            notes=clean(r.get("notes"), True),
            rationale=clean(r.get("rationale")),
            recommendation=clean(life.get("plan") or r.get("action")),
            verification=clean(r.get("verification")),
            asset=aids.get(life.get("asset", ""), ""),
            evidence=refs(keys),
            integrity=("ok" if ok else "review") if keys else "",
        )
        for k in (
            "context",
            "criteria",
            "information",
            "threat",
            "weakness",
            "controls",
            "consequences",
            "evaluation",
            "monitoring",
            "reason",
            "approver",
            "verifier",
        ):
            risk[k] = clean(life.get(k), k in {"approver", "verifier"})
        for k in (
            "criticality",
            "verified_on",
            "decided_on",
            "reviewed",
            "next_review",
            "approval",
        ):
            risk[k] = life.get(k)
        if not ok:
            risk["approval"] = "review"
        for k in ("initial", "forecast", "reassessed"):
            pair = life.get(k)
            if pair and (k != "reassessed" or ok):
                risk[k] = dict(
                    likelihood=pair["likelihood"],
                    impact=pair["impact"],
                    score=pair["likelihood"] * pair["impact"],
                    basis=clean(pair["basis"]),
                )
        suggestion = a.get("suggestions", {}).get(r["id"])
        if suggestion:
            inputs = suggestion["inputs"]
            risk.update(
                suggested_likelihood=suggestion["likelihood"],
                suggested_impact=suggestion["impact"],
                suggested_score=suggestion["score"],
                suggested_severity=method.classify(suggestion["score"])
                if suggestion["score"]
                else "unscored",
                suggested_confidence=suggestion["confidence"],
                decision=inputs["decision"],
                decision_reason=clean(inputs["reason"], True),
                rule=suggestion["rule"],
                importance=suggestion["importance"],
                missing=suggestion["missing"],
                **{
                    ("rating_" + k): v
                    for k, v in inputs.items()
                    if k not in {"decision", "reason"}
                },
            )
        register.append(risk)
    register.sort(key=lambda x: -(x["score"] or 0))
    actions = sorted(register, key=lambda x: x["progress"] == "closed")
    if "risk" in sections:
        out["register"] = register
        out["thresholds"] = list(method.thresholds)
    if "remediation" in sections:
        out["remediation"] = [
            {
                k: r[k]
                for k in (
                    "id",
                    "finding",
                    "score",
                    "validation",
                    "recommendation",
                    "owner",
                    "target",
                    "treatment",
                    "progress",
                    "verification",
                    "verified_on",
                    "evidence",
                    "integrity",
                )
            }
            for r in actions
        ]
    if "executive" in sections:
        out["executive"] = [
            dict(
                organization=clean(info["organization"]),
                scope=clean(info["scope"]),
                objectives=clean(p.objectives),
                asset=clean(info["asset"]),
                assets=len(assets),
                findings=len(register),
                **Counter(r["severity"] for r in register),
            )
        ]
        out["priorities"] = [
            {
                k: r[k]
                for k in ("id", "finding", "score", "validation", "recommendation")
            }
            for r in register
            if r["progress"] != "closed"
        ][:5]
    return out


def spreadsheet(records: list[State], lang: str, fallback: list[str]) -> bytes:
    buffer = StringIO(newline="")
    writer = csv.writer(buffer)
    keys = list(dict.fromkeys(k for r in records for k in r)) or fallback
    writer.writerow(keys)

    def cell(v: Any) -> str:
        if isinstance(v, dict | list):
            return json.dumps(v, ensure_ascii=False)
        text = "" if v is None else str(v)
        return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text

    for row in records:
        writer.writerow(
            cell(row[k][int(lang == "fr")] if k == "topic" else row.get(k))
            for k in keys
        )
    return buffer.getvalue().encode("utf-8-sig")


def package(a: State, p: Publication, lang: str) -> dict[str, bytes]:
    from .report_view import dashboard, document

    data = snapshot(a, p, lang)
    files: dict[str, bytes] = {}
    if p.formats & {"html", "pdf"}:
        other = "en" if lang == "fr" else "fr"
        alternate = a
        if "alternate" in a:
            alternate = dict(
                a, risks=a["alternate"] + [r for r in a["risks"] if r.get("manual")]
            )
        views = {lang: data, other: snapshot(alternate, p, other)}
        views[other]["generated"] = data["generated"]
        pdfs = {code: document(views[code], code) for code in ("en", "fr")}
        if "html" in p.formats:
            files["dashboard.html"] = dashboard(views, lang, pdfs)
        if "pdf" in p.formats:
            for code, body in pdfs.items():
                files[f"audit-{code}.pdf"] = body
    if "json" in p.formats:
        files["assessment.json"] = json.dumps(
            data, indent=2, ensure_ascii=False
        ).encode()
        if "register" in data:
            files["register.json"] = json.dumps(
                {
                    k: data[k]
                    for k in ("redaction", "thresholds", "register", "workflow")
                    if k in data
                },
                ensure_ascii=False,
            ).encode()
    if "csv" in p.formats:
        for key, columns in (
            ("register", ["id", "finding", "score"]),
            ("assets", ["id", "owner"]),
            ("nist", ["id", "status"]),
            ("assessments", ["framework", "ref", "status"]),
            ("missing_evidence", ["framework", "ref", "source"]),
            ("import_issues", ["row", "issue"]),
        ):
            if key in data:
                files[key + ".csv"] = spreadsheet(data[key], lang, columns)
        if "remediation" in data and "register" not in data:
            files["register.csv"] = spreadsheet(
                data["remediation"], lang, ["id", "finding", "progress"]
            )
        if "technical" in data:
            files["technical.csv"] = spreadsheet(
                data["technical"], lang, ["id", "control", "status"]
            )
        if not files:
            for key in ("executive", "iso27001", "evidence"):
                if key in data:
                    files[key + ".csv"] = spreadsheet(data[key], lang, ["id"])
    if "csv" in p.formats and "workflow" in data:
        files["workflow.csv"] = spreadsheet(data["workflow"], lang, ["topic"])
    return files
