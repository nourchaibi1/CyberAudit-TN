"""Regression coverage for v1.4 evidence assistance and review workflows."""

import base64
import csv
import io
import json

import pytest

from cyberaudit.gui import (
    assisted,
    guided,
    questionnaire,
    questionnaire_import,
    report_view,
)
from cyberaudit.gui.assessment import catalog
from cyberaudit.gui.store import Store, uid
from cyberaudit.gui.workflow import Upload, Workflow


def upload(name: str, body: bytes) -> Upload:
    return Upload(
        role="attachment",
        name=name,
        content=base64.b64encode(body).decode("ascii"),
    )


def audit(root):
    store = Store(root)
    flow = Workflow(store, root)
    state = {
        "id": uid(),
        "files": [],
        "info": {"scope": "Office", "simulated": True},
    }
    return flow, state


def test_distinct_findings_collapse_duplicate_observations():
    first = {
        "provider": "native",
        "control": "firewall",
        "status": "PASS",
        "observed": "enabled",
    }
    rows = guided.distinct_findings([first, dict(first), {**first, "status": "FAIL"}])
    assert len(rows) == 2
    assert rows[0] == first


def test_approved_mapping_catalog_keeps_all_relationships():
    controls = catalog(published=True)["controls"]
    links = [link for control in controls for link in control["links"]]
    assert sum(1 + len(link["approvedReferences"]) for link in links) == 98
    assert len({control["ref"] for control in controls if control["links"]}) == 20


def test_html_report_formats_suggestion_without_raw_json():
    _, detail = report_view.record(
        {
            "framework": "ANCS",
            "ref": "8.5",
            "suggestion": {
                "status": "noncompliant",
                "sufficiency": "limited",
                "auditor_validated": False,
                "findings": [{"source": "native", "status": "FAIL"}],
            },
        },
        0,
    )
    assert "Suggested answer Noncompliant" in detail
    assert "Evidence sufficiency Limited" in detail
    assert "Auditor validated No" in detail
    assert '"findings"' not in detail
    _, french_detail = report_view.record(
        {
            "framework": "ANCS",
            "ref": "8.5",
            "suggestion": {
                "status": "noncompliant",
                "sufficiency": "limited",
                "auditor_validated": False,
            },
        },
        1,
    )
    assert french_detail.count("Réponse suggérée") == 1
    assert "Réponse suggérée Non conforme" in french_detail
    assert "Suffisance des preuves Limitée" in french_detail
    assert "Validée par l’auditeur Non" in french_detail
    _, review_detail = report_view.record(
        {
            "framework": "ISO/IEC 27002:2022",
            "ref": "8.22",
            "review_state": "verification_requested",
            "imported": True,
            "verification_requested": True,
        },
        1,
    )
    assert "État de la revue Vérification demandée" in review_detail
    assert "Importé Oui" in review_detail


def test_question_suggestions_are_conservative_and_framework_scoped():
    controls = catalog(published=True)["controls"]
    common = next(
        (control, link)
        for control in controls
        for link in control["links"]
        if {"ancs", "iso"} <= link.get("approvedReferences", {}).keys()
    )
    control, link = common
    view = {
        "rows": [
            {
                "control": link["source"],
                "status": "PASS",
                "provider": "native",
                "name": "Firewall state",
                "collected": "2026-12-01T10:00:00Z",
            }
        ],
        "integrity": {"native-key": "ok"},
        "native": "native-key",
    }
    ancs = questionnaire.suggest(view, {"controls": controls}, "ancs", control["ref"])
    iso = questionnaire.suggest(view, {"controls": controls}, "iso", control["ref"])
    assert ancs["status"] == iso["status"] == "unassessed"
    assert ancs["evidence"] == iso["evidence"] == ["native-key"]
    assert not ancs["auditor_validated"] and not iso["auditor_validated"]


def test_grouped_answers_do_not_invalidate_mapping_review(tmp_path):
    flow, state = audit(tmp_path)
    state["guide"] = {
        "scope": {"frameworks": ["ancs", "iso"], "controls": [], "outcomes": []},
        "reviewed": True,
        "skipped": {},
        "step": 3,
    }
    guided.changed(state, "answer_group", len(state["files"]))
    assert state["guide"]["reviewed"] is True


def test_conditional_mapping_does_not_suggest_a_final_answer():
    controls = catalog(published=True)["controls"]
    control, link = next(
        (control, link)
        for control in controls
        for link in control["links"]
        if link.get("condition") and "ancs" in link.get("approvedReferences", {})
    )
    view = {
        "rows": [
            {
                "control": link["source"],
                "status": "FAIL",
                "provider": "native",
                "name": "Check",
                "collected": "2026-12-01",
            }
        ],
        "integrity": {"native-key": "ok"},
        "native": "native-key",
    }
    suggestion = questionnaire.suggest(
        view, {"controls": controls}, "ancs", control["ref"]
    )
    assert suggestion["conditional"] and suggestion["sufficiency"] == "conditional"
    assert suggestion["status"] == "unassessed"


def test_group_requires_confirmation_and_keeps_framework_decisions_separate(tmp_path):
    flow, state = audit(tmp_path)
    evidence = flow.store.put(
        state, "evidence.txt", b"reviewed evidence", "attachment"
    )["key"]
    controls = catalog(published=True)
    items = [
        {
            "ref": "5.1",
            "status": "partial",
            "final": True,
            "justification": "reviewed",
            "evidence": [evidence],
        },
        {
            "ref": "5.2",
            "status": "noncompliant",
            "final": True,
            "justification": "reviewed",
            "evidence": [evidence],
        },
    ]
    with pytest.raises(ValueError):
        questionnaire.save_group(
            flow,
            state,
            {"framework": "ancs", "answers": items, "confirmed": False},
            controls,
            {"risks": []},
        )
    assert "answers" not in state
    questionnaire.save_group(
        flow,
        state,
        {"framework": "ancs", "answers": items, "confirmed": True},
        controls,
        {"risks": []},
    )
    questionnaire.save_group(
        flow,
        state,
        {
            "framework": "iso",
            "answers": [
                {
                    "ref": "5.1",
                    "status": "compliant",
                    "final": True,
                    "justification": "separate review",
                    "evidence": [evidence],
                },
                {
                    "ref": "5.2",
                    "status": "partial",
                    "final": True,
                    "justification": "separate review",
                    "evidence": [evidence],
                },
            ],
            "confirmed": True,
        },
        controls,
        {"risks": []},
    )
    assert state["answers"]["ancs:5.1"]["status"] == "partial"
    assert state["answers"]["iso:5.1"]["status"] == "compliant"
    assert state["answers"]["ancs:5.2"]["status"] == "noncompliant"
    assert state["answers"]["iso:5.2"]["status"] == "partial"


def test_questionnaire_import_stays_unreviewed_and_flags_scope_mismatch(tmp_path):
    flow, state = audit(tmp_path)
    body = (
        b"framework,framework_version,audit_scope,assessment_date,ref,status,justification,notes,recommendation\n"
        b"ancs,ANCS v3.1,Other Office,2026-12-20,5.1,compliant,old review,,\n"
    )
    result = questionnaire_import.import_answers(
        flow, state, upload("answers.csv", body), catalog(published=True)
    )
    imported = state["imports"]["ancs:5.1"]
    assert result["imported"] == 1
    assert imported["revalidation_required"] and not imported["reviewed"]
    assert imported["audit_scope"] == "Other Office"
    assert any("differs" in item["issue"] for item in result["issues"])
    assert state["files"][-1]["kind"] == "attachment"


def test_questionnaire_import_reports_duplicate_rows(tmp_path):
    flow, state = audit(tmp_path)
    body = (
        b"framework,framework_version,audit_scope,assessment_date,ref,status,justification,notes,recommendation\n"
        b"ancs,ANCS v3.1,Office,2026-12-20,5.1,partial,one,,\n"
        b"ancs,ANCS v3.1,Office,2026-12-20,5.1,compliant,two,,\n"
    )
    result = questionnaire_import.import_answers(
        flow, state, upload("answers.csv", body), catalog(published=True)
    )
    assert result["imported"] == 1
    assert any("duplicate" in issue["issue"] for issue in result["issues"])


def test_json_import_and_download_templates_keep_answers_unreviewed(tmp_path):
    flow, state = audit(tmp_path)
    payload = {
        "framework_version": "ANCS v3.1",
        "audit_scope": "Office",
        "assessment_date": "2026-12-20",
        "answers": [{"framework": "ancs", "ref": "8.5", "status": "partial"}],
    }
    result = questionnaire_import.import_answers(
        flow,
        state,
        upload("answers.json", json.dumps(payload).encode()),
        catalog(published=True),
    )
    imported = state["imports"]["ancs:8.5"]
    assert result["imported"] == 1 and not imported["reviewed"]
    assert "ancs:8.5" not in state.get("answers", {})
    template = json.loads(questionnaire_import.questionnaire_template("json"))
    assert template["answers"]
    csv_template = questionnaire_import.questionnaire_template("csv").decode(
        "utf-8-sig"
    )
    assert "framework_version" in next(csv.reader(io.StringIO(csv_template)))


def test_document_import_suggests_controls_without_assuming_implementation(tmp_path):
    flow, state = audit(tmp_path)
    control = catalog(published=True)["controls"][0]
    body = (
        control["summary"][0]
        + " policy: review the configuration and document evidence."
    ).encode()
    result = questionnaire_import.import_document(
        flow, state, upload("policy.txt", body), catalog(published=True)
    )
    assert result["suggestions"]
    assert all(
        item["reviewed"] is False
        for rows in state["documentSuggestions"].values()
        for item in rows
    )
    assert state["files"][-1]["kind"] == "attachment"


def test_not_applicable_requires_auditor_justification_but_not_technical_evidence(
    tmp_path,
):
    flow, state = audit(tmp_path)
    payload = {
        "framework": "ancs",
        "ref": "5.1",
        "status": "na",
        "final": True,
        "justification": "Outside the audit scope",
    }
    with pytest.raises(ValueError):
        questionnaire.save(
            flow, state, payload | {"justification": ""}, catalog(), {"risks": []}
        )
    questionnaire.save(flow, state, payload, catalog(), {"risks": []})
    assert state["answers"]["ancs:5.1"]["final"]
    assert not state["answers"]["ancs:5.1"]["evidence"]


def test_auditor_can_request_further_verification(tmp_path):
    flow, state = audit(tmp_path)
    questionnaire.save(
        flow,
        state,
        {
            "framework": "ancs",
            "ref": "8.5",
            "status": "unassessed",
            "final": False,
            "verification_requested": True,
            "notes": "Check remote sign-in paths.",
        },
        catalog(published=True),
        {"risks": []},
    )
    assert state["answers"]["ancs:8.5"]["verification_requested"]


def test_risk_starting_points_require_reviewed_answers_and_intact_evidence(tmp_path):
    flow, state = audit(tmp_path)
    evidence = flow.store.put(state, "risk.txt", b"reviewed", "attachment")["key"]
    controls = catalog(published=True)
    state["integrity"] = {evidence: "ok"}
    state["answers"] = {
        "ancs:5.1": {
            "final": False,
            "status": "noncompliant",
            "evidence": [evidence],
        }
    }
    assert not assisted.reviewed_scenarios(state, controls)
    state["answers"]["ancs:5.1"]["final"] = True
    suggestions = assisted.reviewed_scenarios(state, controls)
    assert len(suggestions) == 1
    assert suggestions[0]["score"] is None
    assert {"threat", "business context", "impact"} <= set(suggestions[0]["missing"])
    state["integrity"][evidence] = "modified"
    assert not assisted.reviewed_scenarios(state, controls)


def test_pdf_document_import_is_unreviewed_and_preserves_original(tmp_path):
    from io import BytesIO

    from reportlab.pdfgen.canvas import Canvas

    stream = BytesIO()
    pdf = Canvas(stream)
    pdf.drawString(72, 720, "Access control policy review configuration evidence")
    pdf.save()
    body = stream.getvalue()
    flow, state = audit(tmp_path)
    result = questionnaire_import.import_document(
        flow, state, upload("policy.pdf", body), catalog(published=True)
    )
    ref = state["files"][-1]
    assert result["suggestions"]
    assert flow.store.read(state, ref["key"]) == body
    assert all(
        not item["reviewed"]
        for item in state["documentSuggestions"][result["suggestions"][0]["ref"]]
    )
