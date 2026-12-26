"""Bilingual offline views of the same disclosure-filtered records."""

from __future__ import annotations

import json
from base64 import b64encode
from html import escape
from io import BytesIO
from typing import Any

from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen.canvas import Canvas

from cyberaudit.risk.report import LABELS

from .store import State

HEADINGS = {
    "workflow": ("Audit scope and limitations", "Périmètre et limites"),
    "executive": ("Executive summary", "Synthèse"),
    "priorities": ("Priority findings", "Constats prioritaires"),
    "nist": ("NIST CSF 2.0 · Profiles and gaps", "NIST CSF 2.0 · Profils et écarts"),
    "technical": ("Windows and HardeningKitty", "Windows et HardeningKitty"),
    "interfaces": ("Local configuration", "Configuration locale"),
    "observations": ("Network observations", "Observations réseau"),
    "assets": ("Asset inventory", "Inventaire des actifs"),
    "coverage": ("Assessment coverage", "Couverture des évaluations"),
    "missing_evidence": (
        "Missing and conditional evidence",
        "Preuves manquantes et conditionnelles",
    ),
    "import_issues": ("Import review issues", "Probl?mes de revue des imports"),
    "assessments": ("Questionnaire decisions", "Décisions du questionnaire"),
    "iso27001": ("ISO/IEC 27001:2022 references", "Références ISO/IEC 27001:2022"),
    "register": ("Risk register", "Registre des risques"),
    "remediation": ("Remediation plan", "Plan de remédiation"),
    "evidence": ("Evidence integrity", "Intégrité des preuves"),
}
NOTES = {
    "nist": (
        "Approved evidence references only. Check scope and integrity. Observations cannot establish inventory completeness or compliance.",
        "Références de preuves approuvées uniquement. Vérifiez le périmètre et l’intégrité. Les observations ne prouvent ni l’exhaustivité de l’inventaire ni la conformité.",
    ),
    "executive": (
        "Scope-based review of observations, questionnaires and auditor estimates. Unknowns are left open. Priorities show up to five open scenarios by current score.",
        "Examen des observations, questionnaires et estimations dans le périmètre défini. Les inconnues restent ouvertes. Les cinq premières priorités suivent le score actuel.",
    ),
    "technical": (
        "Point-in-time evidence. Unpaired imports are provisional. Duplicate records are excluded. Missing observations do not establish a pass.",
        "Observations ponctuelles. Les imports non rapprochés sont provisoires. Les doublons sont exclus. Une observation absente ne vaut pas réussite.",
    ),
    "observations": (
        "Nmap is an authorized XML report import. Host observations do not establish vulnerability or asset ownership.",
        "Nmap est une intégration par import XML autorisé. Les observations ne prouvent ni vulnérabilité ni propriété.",
    ),
    "coverage": (
        "Mapped controls and available sources measure evidence coverage only. Human review is required for regulatory conclusions. ISO 27002 is a security assessment reference.",
        "Liens et sources disponibles indiquent uniquement la couverture des preuves. Toute conclusion réglementaire exige une revue humaine. ISO 27002 sert de référence d’évaluation.",
    ),
    "missing_evidence": (
        "Unavailable sources and conditional corroboration remain open until an auditor reviews them.",
        "Les sources indisponibles et corroborations conditionnelles restent en attente jusqu’à leur examen par l’auditeur.",
    ),
    "assessments": (
        "Only finalized decisions with intact evidence count. Conditional links require corroboration. Exclusions require justification.",
        "Seules les décisions finales avec preuves intactes comptent. Les liens conditionnels exigent une corroboration. Les exclusions sont justifiées.",
    ),
    "iso27001": (
        "Optional references only. Verification applies to the mapping source.",
        "Références facultatives. La vérification concerne la source de la correspondance.",
    ),
    "register": (
        "ISO 27005:2018 guidance, superseded by 2022. Current likelihood × impact on a project-defined 5×5 matrix. Forecasts are estimates. Reassessments require dated verification and evidence.",
        "Guide ISO 27005:2018 remplacé en 2022. Vraisemblance × impact actuels sur une matrice 5×5 propre au projet. Les prévisions sont estimées. Toute réévaluation exige une vérification datée et des preuves.",
    ),
    "remediation": (
        "Open actions first, then closed items. Verification instructions are separate from verification evidence.",
        "Actions ouvertes puis clôturées. Les consignes de vérification sont distinctes des preuves.",
    ),
    "evidence": (
        "SHA-256 checks compare files with stored originals at export. Recorded dates indicate registration. Integrity alone cannot establish authenticity. No attachments included.",
        "Le contrôle SHA-256 compare les fichiers aux originaux à l’export. Les dates indiquent l’enregistrement. L’intégrité ne garantit pas l’authenticité. Aucune pièce jointe incluse.",
    ),
}
FIELDS = {
    "initial": ("Initial", "Initial"),
    "forecast": ("Estimated residual", "Résiduel estimé"),
    "reassessed": ("Reassessed after verification", "Réévalué après vérification"),
    "score": ("Current score", "Score actuel"),
    "approval": ("Decision", "Décision"),
    "approved": ("Plan approved", "Plan approuvé"),
    "accepted": ("Risk accepted", "Risque accepté"),
    "rejected": ("Rejected", "Refusé"),
    "pending": ("Pending", "En attente"),
    "review": ("Review required", "À vérifier"),
    "unassessed": ("Unassessed", "Non évalué"),
    "compliant": ("Compliant", "Conforme"),
    "partial": ("Partially compliant", "Partiellement conforme"),
    "noncompliant": ("Noncompliant", "Non conforme"),
    "na": ("Excluded", "Exclu"),
    "available": ("Sources available", "Sources disponibles"),
    "mapped": ("Mapped", "Liés"),
    "approved_links": ("Approved links", "Liens approuvés"),
    "paired": ("Paired", "Rapproché"),
    "verified": ("Verified links", "Liens vérifiés"),
    "observed": ("Observed", "Observation"),
    "ok": ("Intact", "Intact"),
    "missing": ("Missing", "Absent"),
    "suggestion": ("Suggested answer", "Réponse suggérée"),
    "sufficiency": ("Evidence sufficiency", "Suffisance des preuves"),
    "auditor_validated": ("Auditor validated", "Validée par l’auditeur"),
    "modified": ("Modified", "Modifié"),
    "none": ("Confidential", "Confidentiel"),
    "strict": ("Strict redaction", "Masquage strict"),
    "targeted": ("Targeted redaction", "Masquage ciblé"),
    "sim": ("SIMULATED", "SIMULATION"),
    "real": ("PRIVATE", "PRIVÉ"),
    "empty": ("No records available", "Aucune donnée disponible"),
    "5": ("Organizational", "Organisation"),
    "6": ("People", "Personnes"),
    "7": ("Physical", "Physique"),
    "8": ("Technological", "Technologie"),
    "pass": ("Pass", "Réussite"),
    "fail": ("Fail", "Échec"),
    "error": ("Error", "Erreur"),
    "unknown": ("Unknown", "Inconnu"),
    "unscored": ("Unscored", "Sans score"),
    "sha256": ("SHA-256", "SHA-256"),
    "iso": ("Security audit", "Audit de sécurité"),
    "action": ("Action", "Action"),
    "ref": ("Reference", "Référence"),
    "id": ("ID", "ID"),
}
FR = dict(
    organization="Organisation",
    scope="Périmètre",
    objectives="Objectifs",
    asset="Actif",
    assets="Actifs",
    findings="Risques",
    source="Source",
    control="Contrôle",
    finding="Constat",
    status="État",
    expected="Attendu",
    collected="Collecte",
    recommendation="Recommandation",
    limitations="Limites",
    conflict="Conflit",
    evidence="Preuves",
    name="Nom",
    connected="Connecté",
    mac="MAC",
    ips="IP",
    gateway="Passerelle",
    dns="DNS",
    hostname="Hôte",
    device="Équipement",
    criticality="Criticité",
    owner="Responsable",
    integrity="Intégrité",
    pages="Pages",
    page="Page",
    category="Catégorie",
    framework="Référentiel",
    total="Total",
    topic="Sujet",
    draft="Brouillon",
    justification="Justification",
    notes="Notes",
    risk="Risque",
    conditional="Conditionnels",
    review_state="État de la revue",
    imported="Importé",
    import_scope="Périmètre importé",
    import_version="Version importée",
    import_date="Date importée",
    verification_requested="Vérification demandée",
    severity="Gravité",
    validation="Validation",
    target="Échéance",
    treatment="Traitement",
    progress="Avancement",
    rationale="Justification",
    verification="Vérification prévue",
    context="Contexte",
    criteria="Critères",
    information="Information",
    threat="Menace",
    weakness="Vulnérabilité",
    controls="Mesures existantes",
    consequences="Conséquences",
    evaluation="Évaluation",
    monitoring="Suivi",
    reason="Motif",
    approver="Décideur",
    verifier="Vérificateur",
    verified_on="Vérifié le",
    decided_on="Décidé le",
    reviewed="Dernière revue",
    next_review="Prochaine revue",
    recorded="Enregistré le",
    size="Octets",
    audit="Audit Windows",
    attachment="Pièce jointe",
    local="Local",
    up="Actif",
    manual_review="Examen manuel",
    not_assessed="Non évalué",
    insufficient_permissions="Accès limité",
    not_applicable="Sans objet",
)
ENUM = {
    "status",
    "category",
    "draft",
    "validation",
    "progress",
    "severity",
    "treatment",
    "approval",
    "integrity",
    "criticality",
    "source",
}


FR.update(
    comparison="Comparaison",
    current="État actuel",
    target_state="État cible",
    intact="Intégrité vérifiée",
    improvement="Action recommandée",
    priority="Priorité",
    due="Échéance",
    routes="Sources associées",
    suggested_likelihood="Vraisemblance suggérée",
    suggested_impact="Impact suggéré",
    suggested_score="Score suggéré",
    suggested_severity="Gravité suggérée",
    suggested_confidence="Confiance estimée",
    decision_reason="Motif",
    rule="Règle",
    importance="Importance",
    rating_exposure="E · Exposition",
    rating_controls="C · Efficacité",
    rating_sensitivity="S · Sensibilité",
    rating_threat="T · Menace",
    rating_weight="w · Poids",
    rating_weakness="W · Faiblesse",
    rating_consequences="B · Conséquences",
)


def label(k: str, i: int) -> str:
    if k in FIELDS:
        return FIELDS[k][i]
    if k in LABELS and k not in FR:
        return LABELS[k][i]
    return (
        FR.get(k, k.replace("_", " ").capitalize())
        if i
        else k.replace("_", " ").capitalize()
    )


def text(k: str, v: Any, i: int) -> str:
    if (
        i
        and k
        in {
            "comparison",
            "status",
            "decision",
            "suggested_severity",
            "suggested_confidence",
            "priority",
        }
        and isinstance(v, str)
    ):
        translations = {
            "gap": "Écart",
            "aligned": "Aligné",
            "unknown": "À déterminer",
            "pending": "À examiner",
            "met": "Atteint",
            "apply": "Retenu",
            "reject": "Rejeté",
            "review": "À examiner",
            "modify": "Modifié",
            "limited": "Limitée",
            "qualified": "Sous réserve",
            "critical": "Critique",
            "high": "Élevé",
            "medium": "Moyen",
            "low": "Faible",
            "unscored": "Non coté",
        }
        if v in translations:
            return translations[v]
    if i and k == "review_state":
        return {
            "validated": "Validé",
            "verification_requested": "Vérification demandée",
            "conflicting": "Contradictoire",
            "unreviewed": "Non examiné",
        }.get(str(v), str(v))
    if k == "status" and v == "PARTIAL":
        return ("Partial", "Partiel")[i]
    if isinstance(v, bool):
        return ("Yes", "Oui")[i] if v else ("No", "Non")[i]
    if k == "routes" and isinstance(v, list):
        names = {
            "asset": ("Asset", "Actif"),
            "file": ("File", "Fichier"),
            "risk": ("Risk", "Risque"),
            "network": ("Network", "Réseau"),
            "native": ("Windows", "Windows"),
            "csv": ("HardeningKitty", "HardeningKitty"),
        }
        return ", ".join(names.get(x, (x, x))[i] for x in v)
    if i and k == "missing" and isinstance(v, list):
        return ", ".join(
            label(
                str(x).removeprefix("life_")
                if x.startswith("life_") or x in {"criticality", "evidence"}
                else "rating_" + x,
                i,
            )
            for x in v
        )
    if isinstance(v, list):
        return str(v[i]) if k == "topic" else ", ".join(map(str, v))
    if isinstance(v, dict):
        if k == "suggestion":
            status = str(v.get("status", "unassessed"))
            sufficiency = str(v.get("sufficiency", "insufficient"))
            validated = bool(v.get("auditor_validated"))
            sufficiency_label = {
                "conditional": ("Conditional", "Conditionnelle"),
                "limited": ("Limited", "Limitée"),
                "imported_unreviewed": (
                    "Imported, unreviewed",
                    "Importée, non examinée",
                ),
                "insufficient": ("Insufficient", "Insuffisante"),
            }.get(sufficiency, (sufficiency, sufficiency))[i]
            return " · ".join(
                (
                    label(status, i),
                    f"{label('sufficiency', i)} {sufficiency_label}",
                    f"{label('auditor_validated', i)} {text('auditor_validated', validated, i)}",
                )
            )
        if {"likelihood", "impact", "score", "basis"} <= v.keys():
            return f"{v['likelihood']} x {v['impact']} = {v['score']} ({v['basis']})"
        return json.dumps(v, ensure_ascii=False, sort_keys=True)
    if k in ENUM and str(v).lower() in (FIELDS.keys() | FR.keys() | LABELS.keys()):
        return label(str(v).lower(), i)
    return str(v)


def record(row: State, i: int) -> tuple[str, str]:
    title = []
    detail = []
    for k, v in row.items():
        if v in (None, "", [], False) and not isinstance(v, int | bool):
            continue
        if k in ("mapped", "conflict") and v is False:
            continue
        if k == "comparison" and v == "unknown" and row.get("status") == "pending":
            continue
        if k == "status" and "comparison" in row:
            value = {
                "pending": ("Unreviewed", "À examiner"),
                "met": ("Achieved", "Atteint"),
                "partial": ("Partial", "Partiel"),
                "absent": ("Absent", "Absent"),
                "na": ("Out of scope", "Hors périmètre"),
            }[v][i]
        else:
            value = text(k, v, i)
        if k in (
            "id",
            "finding",
            "framework",
            "ref",
            "topic",
            "organization",
            "device",
            "name",
        ) or (k == "category" and "topic" not in row):
            title.append(value)
        elif k != "category" or "topic" not in row:
            field = "approved_links" if k == "approved" else k
            if k == "target" and "comparison" in row:
                field = "target_state"
            detail.append(label(field, i) + " " + value)
    return "  /  ".join(title) or str(row.get("source", "")), "   ·   ".join(detail)


def note(data: State, key: str, i: int) -> str:
    s = NOTES.get(key, ("", ""))[i]
    if key == "register":
        s += "  " + "   /   ".join(
            label(k, i) + " " + str(v) + "+"
            for k, v in zip(
                ("medium", "high", "critical"), data["thresholds"], strict=True
            )
        )
    return s


def banner(data: State, i: int) -> str:
    return "   /   ".join(
        (
            label("sim" if data["simulated"] else "real", i),
            label(data["redaction"], i),
            data["generated"][:16].replace("T", " "),
        )
    )


def matrix(data: State) -> list[tuple[int, int, int, str]]:
    cells = []
    for y in range(5, 0, -1):
        for x in range(1, 6):
            count = sum(
                r["likelihood"] == y and r["impact"] == x and bool(r["score"])
                for r in data["register"]
            )
            color = ("#BDEBDD", "#FFE391", "#FFB380", "#FF9292")[
                sum(x * y >= v for v in data["thresholds"])
            ]
            cells.append((y, x, count, color))
    return cells


def metrics(data: State, i: int) -> list[tuple[str, int]]:
    summary = data["executive"][0]
    return [
        (label(k, i), summary.get(k, 0))
        for k in ("assets", "findings", "critical", "high", "unscored")
    ]


def document(data: State, lang: str) -> bytes:
    i = int(lang == "fr")
    buffer = BytesIO()
    pdf = Canvas(buffer, pagesize=A4, pageCompression=1)
    pdf.setTitle("CyberAudit-TN | " + label("iso", i))
    ink = "#122D46"
    teal = "#00756F"

    def line(
        x: float,
        y: float,
        s: str,
        size: float = 9,
        bold: bool = False,
        color: str = ink,
    ) -> None:
        pdf.setFont("Helvetica-Bold" if bold else "Helvetica", size)
        pdf.setFillColor(color)
        pdf.drawString(x, y, s)

    def page() -> int:
        pdf.setFillColor(ink)
        pdf.rect(0, 774, 596, 68, fill=1, stroke=0)
        line(34, 808, "CyberAudit-TN", 16, True, "#FFFFFF")
        line(34, 788, label("iso", i), 10, False, "#C9ECED")
        line(272, 804, banner(data, i), 8, True, "#FFFFFF")
        line(34, 23, banner(data, i), 8, False, teal)
        line(524, 23, f"{pdf.getPageNumber():02}", 10, True)
        return 749

    y = page()
    for key, titles in HEADINGS.items():
        if key not in data:
            continue
        extra = 128 if key == "register" else 0
        if y < 160 + extra:
            pdf.showPage()
            y = page()
        line(34, y, titles[i], 15, True, teal)
        y -= 17
        if key == "executive":
            for pos, (metric, count) in enumerate(metrics(data, i)):
                left = 34 + pos * 106
                pdf.setFillColor("#EAF5F4" if pos != 2 else "#FCEEE6")
                pdf.rect(left, y - 44, 101, 46, fill=1, stroke=0)
                line(left + 8, y - 17, str(count), 15, True)
                line(left + 8, y - 34, metric, 9, True, teal)
            y -= 60
        for phrase in simpleSplit(note(data, key, i), "Helvetica", 9, 520):
            line(34, y, phrase, 9)
            y -= 12
        if key == "register":
            for ly, im, num, color in matrix(data):
                x = 35 + im * 35
                cy = y - (6 - ly) * 18
                pdf.setFillColor(color)
                pdf.rect(x, cy, 32, 16, fill=1, stroke=0)
                line(x + 10, cy + 4, str(num), 9, True)
                if im == 1:
                    line(50, cy + 4, str(ly))
                if ly == 1:
                    line(x + 11, cy - 11, str(im))
            line(
                265,
                y - 20,
                label("likelihood", i) + " × " + label("impact", i),
                10,
                True,
            )
            for index, level in enumerate(
                ("critical", "high", "medium", "low", "unscored")
            ):
                n = sum(r["severity"] == level for r in data[key])
                line(265, y - 36 - index * 13, label(level, i) + "   " + str(n))
            y -= 115
        if not data[key]:
            line(34, y - 6, label("empty", i))
            y -= 24
        for row in data[key]:
            title, body = record(row, i)
            lines = []
            for value, bold in ((title, True), (body, False)):
                font = "Helvetica-Bold" if bold else "Helvetica"
                # Bound uninterrupted identifiers before wrapping.
                words = " ".join(
                    w[j : j + 76] for w in value.split() for j in range(0, len(w), 76)
                )
                for phrase in simpleSplit(words, font, 9, 510):
                    while pdf.stringWidth(phrase, font, 9) > 515:
                        lines.append((phrase[:54], bold))
                        phrase = phrase[54:]
                    lines.append((phrase, bold))
            if y < 56 + min(650, len(lines) * 12):
                pdf.showPage()
                y = page()
                line(34, y, titles[i], 12, True, teal)
                y -= 20
            pdf.setStrokeColor("#DBE6EA")
            pdf.line(34, y, 560, y)
            y -= 13
            for phrase, bold in lines:
                if y < 45:
                    pdf.showPage()
                    y = page()
                line(36, y, phrase, 9, bold, ink if bold else "#365269")
                y -= 12
            y -= 4
        y -= 14
    pdf.save()
    return buffer.getvalue()


STYLE = """
.metrics{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}.metrics div{background:#eaf5f4;padding:12px 18px;border-radius:9px;flex:1}.metrics div:nth-child(3){background:#fceee6}.metrics b{display:block;font-size:26px}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui;color:#183650;background:#f1f5f7}
header{background:#102b43;color:white;padding:22px max(5%,(100% - 1120px)/2)}
header div,aside,nav{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
header strong{font-size:20px;margin-right:auto}header small{color:#a8e4df}
main{max-width:1152px;margin:auto;padding:0 16px 80px}
h1{font-size:34px;letter-spacing:-1px;margin-bottom:10px}h2{font-size:21px;color:#076d68;margin:0}
section,aside{background:white;padding:22px;border-radius:14px;margin-top:18px;border:1px solid #dae4e9}
aside{position:sticky;top:0;z-index:1;box-shadow:0 5px 20px #1836500c;padding:14px}
button,input,select,a{font:inherit;color:inherit;background:white;padding:8px 14px;border:1px solid #b6ccd5;border-radius:8px;max-width:100%}
button,a,select{cursor:pointer}a,header button{background:#08736f;color:white;text-decoration:none;border:none}
input{flex:1;min-width:160px}article{padding:14px 0;border-top:1px solid #dae4e9;overflow-wrap:anywhere}
p{margin:5px 0 12px;color:#456278}article p{margin-bottom:0;font-size:14px}
.grid{display:grid;grid-template-columns:repeat(5,1fr);gap:5px;width:min(100%,360px)}
.grid button{border:0;font-weight:bold;padding:9px}.grid button.active{outline:3px solid #163656}
.chart{display:flex;gap:6%;flex-wrap:wrap;padding:12px 0 22px}.bars{min-width:220px;flex:1}
.bars b{display:block;margin-top:5px}progress{width:100%;accent-color:#057970}
[hidden]{display:none!important}@media(max-width:640px){aside{position:static}section{padding:14px}h1{font-size:26px}}
"""
SCRIPT = """
const mains=[...document.querySelectorAll('main')];
function show(lang){
 document.documentElement.lang=lang;
 mains.forEach(m=>m.hidden=m.lang!==lang);
 document.getElementById('switch').textContent=lang==='en'?'Français':'English';
}
document.getElementById('switch').onclick=()=>show(document.documentElement.lang==='en'?'fr':'en');
for(const m of mains){
 const input=m.querySelector('input'),select=m.querySelector('select'),status=m.querySelector('output');
 let cell='';
 function filter(){
  let count=0;
  for(const section of m.querySelectorAll('section')){
   section.hidden=!!select.value && section.id!==select.value;
   for(const row of section.querySelectorAll('article')){
    row.hidden=!row.textContent.toLowerCase().includes(input.value.toLowerCase()) || (!!cell && row.dataset.cell!==cell);
    if(!section.hidden&&!row.hidden)count++;
   }
  }
  status.textContent=count+(m.lang==='en'?' records':' éléments');
  for(const b of m.querySelectorAll('.grid button'))b.classList.toggle('active',cell===b.dataset.cell);
 }
 input.oninput=filter;
 select.onchange=()=>{cell='';filter()};
 m.querySelector('.reset').onclick=()=>{input.value=select.value=cell='';filter()};
 for(const b of m.querySelectorAll('.grid button'))b.onclick=()=>{
  cell=cell===b.dataset.cell?'':b.dataset.cell;
  select.value=b.closest('section').id;filter()
 };
 filter();
}
show(document.documentElement.lang)
"""


def dashboard(views: dict[str, State], lang: str, pdfs: dict[str, bytes]) -> bytes:
    parts = [
        f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>CyberAudit-TN · Audit</title><style>{STYLE}</style></head><body>
<header><div><strong>CyberAudit-TN</strong><button id="switch">EN / FR</button>"""
    ]
    for code, body in pdfs.items():
        parts.append(
            f'<a download="audit-{code}.pdf" href="data:application/pdf;base64,{b64encode(body).decode()}">PDF {code.upper()}</a>'
        )
    parts.append("</div></header>")
    for i, code in enumerate(("en", "fr")):
        data = views[code]
        parts.append(
            f'<main lang="{code}" {"hidden" if code != lang else ""}><h1>{label("iso", i)}</h1><small>{escape(banner(data, i))}</small>'
        )
        search = ("Search records", "Rechercher")[i]
        parts.append(
            f'<aside><input type="search" placeholder="{search}" aria-label="{search}"><select aria-label="Module"><option value="">{("All modules", "Tous les modules")[i]}</option>'
        )
        for k, h in HEADINGS.items():
            if k in data:
                parts.append(f'<option value="{code}-{k}">{h[i]}</option>')
        parts.append(
            f'</select><button class="reset">{("Reset", "Réinitialiser")[i]}</button><output></output></aside>'
        )
        for k, h in HEADINGS.items():
            if k not in data:
                continue
            parts.append(
                f'<section id="{code}-{k}"><h2>{h[i]}</h2><p>{escape(note(data, k, i))}</p>'
            )
            if k == "executive":
                parts.append(
                    '<div class="metrics">'
                    + "".join(
                        f"<div><b>{count}</b>{metric}</div>"
                        for metric, count in metrics(data, i)
                    )
                    + "</div>"
                )
            if k == "register":
                parts.append(
                    f'<b>{label("likelihood", i)} (5–1) × {label("impact", i)} (1–5)</b><div class="chart"><div class="grid">'
                )
                for y, x, count, color in matrix(data):
                    parts.append(
                        f'<button style="background:{color}" data-cell="{y}-{x}" title="{y} × {x}">{count}</button>'
                    )
                parts.append('</div><div class="bars">')
                for level in ("critical", "high", "medium", "low", "unscored"):
                    n = sum(r["severity"] == level for r in data[k])
                    parts.append(
                        f'<b>{label(level, i)} · {n}</b><progress max="{max(1, len(data[k]))}" value="{n}"></progress>'
                    )
                parts.append("</div></div>")
            for row in data[k]:
                title, bodytext = record(row, i)
                cell = (
                    f"{row['likelihood']}-{row['impact']}"
                    if k == "register" and row["score"]
                    else ""
                )
                parts.append(
                    f'<article data-cell="{cell}"><b>{escape(title)}</b><p>{escape(bodytext)}</p></article>'
                )
            if not data[k]:
                parts.append(f"<p>{label('empty', i)}</p>")
            parts.append("</section>")
        parts.append("</main>")
    return ("".join(parts) + f"<script>{SCRIPT}</script></body></html>").encode()
