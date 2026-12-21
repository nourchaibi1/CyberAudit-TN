"""Shared language and register projection for CLI, HTML and PDF."""

import csv
import json
from dataclasses import asdict, dataclass
from io import StringIO

from cyberaudit.integrations.dependency import BASELINE
from cyberaudit.unified.models import Dataset

from .engine import COLORS, LEVELS, Register, Risk

LABELS = {
    "progress": ("Remediation", "Remédiation"),
    "open": ("Open", "Ouvert"),
    "in_progress": ("In progress", "En cours"),
    "pending_verification": ("Pending verification", "À vérifier"),
    "closed": ("Closed", "Clôturé"),
    "notes": ("Auditor notes", "Notes de l’auditeur"),
    "description": ("Risk description", "Description du risque"),
    "gap": (
        "The recorded setting differs from the expected safeguard.",
        "Le paramètre relevé diffère de la protection attendue.",
    ),
    "uncertain": (
        "Evidence is inconclusive. No vulnerability confirmed.",
        "Preuves insuffisantes. Aucune vulnérabilité confirmée.",
    ),
    "actual": ("Observed", "Observé"),
    "expected": ("Expected", "Attendu"),
    "summary": ("Risk overview", "Synthèse des risques"),
    "matrix": ("Risk matrix", "Matrice des risques"),
    "distribution": ("Severity distribution", "Répartition par gravité"),
    "register": ("Risk register", "Registre des risques"),
    "plan": ("Remediation plan", "Plan de remédiation"),
    "review": ("Review queue", "File de revue"),
    "likelihood": ("Likelihood", "Vraisemblance"),
    "impact": ("Impact", "Impact"),
    "method": (
        "Likelihood × impact, each from 1 to 5. Project thresholds and suggested timeframes only. No regulatory deadlines.",
        "Vraisemblance × impact, de 1 à 5. Seuils et délais indicatifs du projet, sans échéance réglementaire.",
    ),
    "legend": (
        "Cells count scored findings. Blank scores need auditor input. A technical result alone cannot establish business impact.",
        "Les cases comptent les constats cotés. Les scores absents nécessitent une revue. Un résultat technique seul ne détermine pas l’impact métier.",
    ),
    "scored": ("Scored", "Cotés"),
    "critical": ("Critical", "Critique"),
    "high": ("High", "Élevé"),
    "medium": ("Medium", "Moyen"),
    "low": ("Low", "Faible"),
    "unscored": ("Unscored", "Sans score"),
    "awaiting": ("Awaiting score", "À coter"),
    "evidence": ("Evidence review", "Preuves à revoir"),
    "provisional": ("Provisional", "Provisoire"),
    "validated": ("Validated", "Validé"),
    "pending_review": ("Pending review", "En attente"),
    "mitigate": ("Mitigate", "Réduire"),
    "accept": ("Accept", "Accepter"),
    "transfer": ("Transfer", "Transférer"),
    "avoid": ("Avoid", "Éviter"),
    "owner": ("Owner", "Responsable"),
    "target": ("Target date", "Échéance"),
    "treatment": ("Treatment", "Traitement"),
    "days": ("days", "jours"),
    "priority": ("Priority", "Priorité"),
    "action": ("Suggested action", "Action proposée"),
    "verify": ("Verification", "Vérification"),
    "confidence": ("Evidence confidence", "Confiance dans les preuves"),
    "observed": ("Observed", "Observé"),
    "qualified": ("Qualified", "Avec réserves"),
    "limited": ("Limited", "Limitée"),
    "consequence": ("Potential consequence", "Conséquence possible"),
    "rationale": ("Scoring rationale", "Justification du score"),
    "time": ("Suggested window", "Délai indicatif"),
    "all": ("All severities", "Toutes les gravités"),
    "search": ("Search risks", "Rechercher un risque"),
    "reset": ("Reset", "Réinitialiser"),
    "empty": ("No matching findings", "Aucun constat correspondant"),
    "check": (
        "Repeat the same check in the original scope and compare new evidence with the approved baseline.",
        "Répéter le contrôle à périmètre identique et comparer les nouvelles preuves à la référence approuvée.",
    ),
    "collect": (
        "Confirm applicability and obtain a complete, consistent observation before scoring.",
        "Confirmer le périmètre et recueillir une preuve complète et cohérente avant la cotation.",
    ),
    "hk": (
        "Review the effective user policy against the authorized baseline. Have the owner resolve any confirmed deviation.",
        "Comparer la stratégie utilisateur effective à la référence autorisée. Faire corriger tout écart confirmé par le responsable.",
    ),
    "network": (
        "Unintended network access could disrupt services.",
        "Un accès réseau indésirable pourrait perturber les services.",
    ),
    "identity": (
        "Unauthorized account use could expose information.",
        "Un usage non autorisé du compte pourrait exposer des données.",
    ),
    "endpoint": (
        "Untrusted code could interrupt work or damage files.",
        "Un code non fiable pourrait interrompre le travail ou altérer des fichiers.",
    ),
    "data": (
        "Device loss could expose stored information.",
        "La perte du poste pourrait exposer des informations stockées.",
    ),
    "updates": (
        "Delayed fixes could prolong service exposure.",
        "Des correctifs tardifs pourraient prolonger l’exposition du service.",
    ),
    "logging": (
        "Missing events could delay investigations.",
        "Des événements manquants pourraient retarder les enquêtes.",
    ),
    "generic": (
        "A policy deviation could weaken safeguards for the affected workflow. Confirm the business dependency.",
        "Un écart de configuration pourrait fragiliser l’activité concernée. Confirmer les dépendances métier.",
    ),
    "macro": (
        "Review internet macro blocking for the affected Office application and document justified exceptions.",
        "Vérifier le blocage des macros Internet dans l’application Office concernée et documenter les dérogations.",
    ),
    "logfix": (
        "Review script logging with the privacy owner and confirm approved collection settings.",
        "Revoir la journalisation des scripts avec le responsable de la confidentialité et confirmer les réglages autorisés.",
    ),
    "issue": ("Finding", "Constat"),
    "validation": ("Validation", "Validation"),
    "score": ("Score", "Score"),
    "severity": ("Severity", "Gravité"),
    "scope": ("Project method", "Méthode du projet"),
    "source": ("Evidence", "Preuve"),
}


VERIFY = {
    "win-defender": (
        "Confirm current antivirus and real-time protection status against the approved product.",
        "Comparer l’état de l’antivirus et de la protection en temps réel au produit approuvé.",
    ),
    "win-firewall": (
        "Check each active profile and reconcile exceptions with the approved rules.",
        "Contrôler chaque profil actif et rapprocher les exceptions des règles approuvées.",
    ),
    "win-smb1": (
        "Repeat the SMB server check and review any documented legacy dependency.",
        "Répéter le contrôle du serveur SMB et examiner les dépendances historiques documentées.",
    ),
    "win-uac": (
        "Recheck UAC and the effective administrator prompt policy.",
        "Revérifier UAC et la stratégie effective des invites administrateur.",
    ),
    "win-password-policy": (
        "Compare effective minimum length with policy, including any domain override.",
        "Comparer la longueur minimale effective à la politique, y compris les règles du domaine.",
    ),
    "win-lockout-policy": (
        "Compare the effective threshold, duration and reset interval with policy.",
        "Comparer le seuil, la durée et le délai de réinitialisation effectifs à la politique.",
    ),
    "win-local-admins": (
        "Reconcile a privately authorized roster with the approved assignments.",
        "Rapprocher la liste autorisée des membres et les attributions approuvées.",
    ),
    "win-bitlocker": (
        "Confirm system volume protection and review recovery arrangements separately.",
        "Confirmer la protection du volume système et examiner séparément la récupération.",
    ),
    "win-updates": (
        "Recheck update policy and inspect recent installation records.",
        "Revérifier la politique de mise à jour et les installations récentes.",
    ),
    "win-rdp": (
        "Confirm remote desktop state, network level authentication and approved access scope.",
        "Contrôler le bureau à distance, l’authentification réseau et le périmètre autorisé.",
    ),
    "macro": (
        "Confirm the effective Office policy for this profile and compare a fresh authorized CSV.",
        "Confirmer la stratégie Office effective du profil et comparer un nouvel export CSV autorisé.",
    ),
    "logging": (
        "Confirm the policy and check delivery of an authorized sample event without exporting its contents.",
        "Vérifier la stratégie et la réception d’un événement témoin autorisé sans en exporter le contenu.",
    ),
}


@dataclass(frozen=True)
class Entry:
    id: str
    finding: str
    description: str
    provider: str
    assessment: str
    evidence_id: str
    evidence_sha256: str
    status: str
    confidence: str
    likelihood: int | None
    impact: int | None
    score: int | None
    severity: str
    validation: str
    rationale: str
    ancs: str
    iso: str
    consequence: str
    action: str
    verification: str
    timeframe: str
    owner: str
    target: str
    treatment: str
    progress: str
    notes: str

    @property
    def refs(self) -> str:
        return (
            " · ".join(
                x
                for x in (
                    "ANCS " + self.ancs if self.ancs else "",
                    "ISO " + self.iso if self.iso else "",
                )
                if x
            )
            or "—"
        )


class RiskView:
    def __init__(self, register: Register, lang: str, labels: dict[str, str]):
        self.reg = register
        self.fr = int(lang == "fr")
        self.t = {key: pair[int(lang == "fr")] for key, pair in LABELS.items()}
        self.levels = LEVELS[::-1]
        self.colors = COLORS
        cuts = (1, *register.method.thresholds, 26)
        self.ranges = {
            key: f"{cuts[i]}–{cuts[i + 1] - 1}" for i, key in enumerate(LEVELS)
        }
        self.entries = [self.entry(item, labels) for item in register.items]

    def entry(self, item: Risk, labels: dict[str, str]) -> Entry:
        row = item.row
        d = item.decision
        t = self.t
        native = row.provider == "native"
        title = labels.get(row.control, row.name) if native else row.name
        domain = row.domain.lower() if native else "generic"
        action = labels.get("fix_" + row.control, t["hk"]) if native else t["hk"]
        procedure = row.control if native else ""
        known = (
            not native
            and row.version == "0.9.4"
            and self.reg.baseline == BASELINE
            and row.expected == "1"
        )
        if known and row.control in ("4407", "4411", "4415"):
            domain, action = "endpoint", t["macro"]
            procedure = "macro"
        if known and row.control == "4300":
            domain, action = "logging", t["logfix"]
            procedure = "logging"
        if item.validation == "evidence":
            action = t["collect"]
            procedure = ""

        def refs(framework: str) -> str:
            return ", ".join(
                sorted({x.ref for x in row.links if x.framework == framework})
            )

        description = t["uncertain"] if item.validation == "evidence" else t["gap"]
        if item.validation != "evidence" and row.expected:
            description += f" {t['actual']} · {row.observed[:160]} / {t['expected']} · {row.expected[:160]}"
        return Entry(
            item.id,
            title or row.control,
            description,
            row.provider,
            row.control,
            row.uid,
            row.source,
            row.status,
            item.confidence,
            d.likelihood,
            d.impact,
            item.score,
            item.severity,
            item.validation,
            d.rationale or "",
            refs("ANCS"),
            refs("ISO"),
            t.get(domain, t["generic"]) if item.validation != "evidence" else "",
            action,
            VERIFY[procedure][self.fr] if procedure else t["check"],
            self.reg.method.window(item.severity, t["days"]) if item.score else "",
            d.owner or "",
            str(d.target or ""),
            d.treatment,
            d.progress,
            d.notes or "",
        )

    def export(self, b: Dataset, fmt: str) -> bytes:
        rows = [asdict(e) for e in self.entries]
        if fmt == "json":
            return json.dumps(
                dict(
                    session=b.session,
                    simulated=b.simulated,
                    redaction=b.redaction,
                    method=self.reg.method.model_dump(),
                    register=rows,
                ),
                ensure_ascii=False,
                indent=2,
            ).encode()
        stream = StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(["session", "simulated", "redaction", *Entry.__annotations__])
        for row in rows:
            values = [b.session, b.simulated, b.redaction, *row.values()]
            writer.writerow(
                [
                    "'" + x
                    if isinstance(x, str)
                    and x.lstrip().startswith(("=", "-", "+", "@"))
                    else x
                    for x in values
                ]
            )
        return stream.getvalue().encode("utf-8-sig")
