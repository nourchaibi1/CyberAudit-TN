"""Local questionnaire and document import suggestions for human review."""

from __future__ import annotations

import csv
import io
import json
import re
import unicodedata
from datetime import date
from typing import Any

from pypdf import PdfReader

from cyberaudit.review import unique

from .store import State
from .workflow import Upload, Workflow

STATUSES = {"compliant", "partial", "noncompliant", "na"}
VERSIONS = {"ancs": "ANCS v3.1", "iso": "ISO/IEC 27002:2022"}
HEADERS = [
    "framework",
    "framework_version",
    "audit_scope",
    "assessment_date",
    "ref",
    "status",
    "justification",
    "notes",
    "recommendation",
]


def _records(body: bytes, suffix: str) -> tuple[dict[str, Any], list[dict[str, str]]]:
    if suffix == ".json":
        root = json.loads(body.decode("utf-8-sig"), object_pairs_hook=unique)
        if not isinstance(root, dict) or not isinstance(root.get("answers"), list):
            raise ValueError("Expected an object with an answers list")
        return root, root["answers"]
    text = body.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if not reader.fieldnames or len(reader.fieldnames) != len(set(reader.fieldnames)):
        raise ValueError("Missing or duplicate CSV headers")
    if set(HEADERS) - set(reader.fieldnames):
        raise ValueError("Questionnaire CSV template columns are required")
    metadata: dict[str, Any] = {}
    return metadata, list(reader)


def import_answers(
    flow: Workflow, audit: State, upload: Upload, catalog: State
) -> State:
    if upload.role != "attachment":
        raise ValueError("Questionnaire import must be an attachment")
    body, suffix = upload.decode()
    if suffix not in {".csv", ".json"}:
        raise ValueError("Questionnaire import must be CSV or JSON")
    metadata, records = _records(body, suffix)
    if not records:
        raise ValueError("Questionnaire has no answer rows")
    allowed = {row["ref"] for row in catalog["controls"]}
    keys: list[tuple[int, str]] = []
    issues: list[dict[str, str]] = []
    validated: list[dict[str, Any]] = []
    for index, row in enumerate(records, 2):
        if not isinstance(row, dict):
            issues.append({"row": str(index), "issue": "not an object"})
            continue
        fw = str(row.get("framework", "")).strip().lower()
        ref = str(row.get("ref", "")).strip()
        status = str(row.get("status", "")).strip().lower()
        row_key = (index, f"{fw}:{ref}")
        if fw not in VERSIONS or ref not in allowed or status not in STATUSES:
            issues.append(
                {"row": str(index), "issue": "unknown framework, control or answer"}
            )
            continue
        if row_key[1] in {value for _, value in keys}:
            issues.append(
                {"row": str(index), "issue": "duplicate framework and control"}
            )
            continue
        version = str(
            row.get("framework_version", metadata.get("framework_version", ""))
        ).strip()
        scope = str(row.get("audit_scope", metadata.get("audit_scope", ""))).strip()
        stamp = str(
            row.get("assessment_date", metadata.get("assessment_date", ""))
        ).strip()
        try:
            valid_date = date.fromisoformat(stamp)
        except ValueError:
            valid_date = None
        if not version or not scope or valid_date is None:
            issues.append(
                {
                    "row": str(index),
                    "issue": "scope, framework version and assessment date are required",
                }
            )
        elif valid_date > date.today():
            issues.append(
                {"row": str(index), "issue": "assessment date is in the future"}
            )
        elif version != VERSIONS[fw] or scope != audit["info"]["scope"]:
            issues.append(
                {
                    "row": str(index),
                    "issue": "scope or framework version differs; auditor revalidation required",
                }
            )
        keys.append(row_key)
        validated.append(
            {
                "framework": fw,
                "ref": ref,
                "status": status,
                "justification": str(row.get("justification", "")).strip(),
                "notes": str(row.get("notes", "")).strip(),
                "recommendation": str(row.get("recommendation", "")).strip(),
                "framework_version": version,
                "audit_scope": scope,
                "assessment_date": stamp,
                "revalidation_required": True,
            }
        )
    if not validated:
        raise ValueError("No valid questionnaire records were found")
    flow.upload(audit, upload)
    evidence_key = audit["files"][-1]["key"]
    imported = audit.setdefault("imports", {})
    for row in validated:
        record_key = f"{row['framework']}:{row['ref']}"
        existing = audit.get("answers", {}).get(record_key)
        conflict = bool(existing and existing.get("status") != row["status"])
        imported[record_key] = {
            **row,
            "evidence": [evidence_key],
            "conflict": conflict,
            "reviewed": False,
        }
        if conflict:
            issues.append(
                {"row": record_key, "issue": "conflicts with a saved auditor answer"}
            )
    audit["importIssues"] = issues
    return {"imported": len(validated), "issues": issues, "file": evidence_key}


def import_document(
    flow: Workflow, audit: State, upload: Upload, catalog: State
) -> State:
    if upload.role != "attachment":
        raise ValueError("Document import must be an attachment")
    body, suffix = upload.decode()
    if suffix == ".txt":
        text = body.decode("utf-8-sig")
    elif suffix == ".pdf":
        reader = PdfReader(io.BytesIO(body), strict=True)
        if reader.is_encrypted:
            raise ValueError("Encrypted PDFs are not supported")
        text = "\n".join(page.extract_text() or "" for page in reader.pages[:300])
    else:
        raise ValueError("Policy and procedure imports must be PDF or text")
    normalized = unicodedata.normalize("NFKC", text).casefold()
    tokens = set(re.findall(r"[\w'-]{4,}", normalized))
    if not tokens:
        raise ValueError("No searchable text was found")
    suggestions = []
    for control in catalog["controls"]:
        words = {
            token
            for field in ("summary", "question", "expected")
            for sentence in control[field]
            for token in re.findall(
                r"[\w'-]{4,}", unicodedata.normalize("NFKC", sentence).casefold()
            )
        }
        matched = sorted(words & tokens)
        if not matched:
            continue
        term = matched[0]
        position = normalized.find(term)
        excerpt = (
            text[max(0, position - 90) : position + 150].replace("\n", " ").strip()
        )
        suggestions.append(
            {"ref": control["ref"], "terms": matched[:8], "excerpt": excerpt[:240]}
        )
    flow.upload(audit, upload)
    key = audit["files"][-1]["key"]
    for item in suggestions:
        audit.setdefault("documentSuggestions", {}).setdefault(item["ref"], []).append(
            {**item, "file": key, "reviewed": False}
        )
    return {"file": key, "suggestions": suggestions}


def questionnaire_template(extension: str) -> bytes:
    if extension == "json":
        value = {
            "framework_version": "ANCS v3.1",
            "audit_scope": "Replace with exact audit scope",
            "assessment_date": "YYYY-MM-DD",
            "answers": [
                {
                    "framework": "ancs",
                    "ref": "5.1",
                    "status": "partial",
                    "justification": "",
                    "notes": "",
                    "recommendation": "",
                }
            ],
        }
        return json.dumps(value, indent=2, ensure_ascii=False).encode("utf-8")
    if extension == "csv":
        stream = io.StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(HEADERS)
        writer.writerow(
            [
                "ancs",
                VERSIONS["ancs"],
                "Replace with exact audit scope",
                "YYYY-MM-DD",
                "5.1",
                "partial",
                "",
                "",
                "",
            ]
        )
        return stream.getvalue().encode("utf-8-sig")
    raise ValueError("Unknown questionnaire template")
