"""Bilingual external evidence, isolated from native compliance models."""

from base64 import b64encode
from collections import Counter
from secrets import token_urlsafe

from jinja2 import Environment, PackageLoader, StrictUndefined

from cyberaudit.integrations.models import Assessment, Finding

from .pdf import GRAY, LEFT, LIGHT, NAVY, TEAL, WIDTH, Surface, W

LABELS = {
    "title": ("Imported checks", "Contrôles importés"),
    "duplicates": ("Confirmed duplicates", "Doublons confirmés"),
    "review": ("Manual review", "Revue manuelle"),
    "priority": ("Priority", "Priorité"),
    "category": ("Category", "Catégorie"),
    "expected": ("Expected", "Attendu"),
    "observed": ("Observed", "Observé"),
    "fallback": ("Baseline default (unverified)", "Valeur par défaut (non vérifiée)"),
    "absent": (
        "No observed value. Verify the effective setting.",
        "Aucune valeur observée. Vérifier le paramètre effectif.",
    ),
    "legacy": (
        "Evidence origin unavailable. Review the source CSV.",
        "Origine indisponible. Vérifier le CSV source.",
    ),
    "language": (
        "Collection language warning. Check language-dependent results against the local settings.",
        "Avertissement de langue lors de la collecte. Vérifier les résultats sensibles à la langue sur le poste.",
    ),
    "locale_note": (
        "Check the collection log for language warnings. The CSV omits them.",
        "Consulter le journal pour les alertes de langue absentes du CSV.",
    ),
    "recommendation": ("Recommendation", "Recommandation"),
    "baseline": ("Baseline", "Référentiel"),
    "collected": ("Collected", "Collecte"),
    "severity": ("Severity", "Gravité"),
    "original_status": ("Source verdict", "Verdict source"),
    "duplicate_of": ("Duplicate of", "Doublon de"),
    "unknown": ("Unknown", "Inconnu"),
    "na": ("Not applicable", "Sans objet"),
    "pass": ("Passed", "Réussi"),
    "fail": ("Failed", "Échec"),
    "error": ("Error", "Erreur"),
    "all": ("All statuses", "Tous les états"),
    "search": ("Search", "Rechercher"),
    "note": (
        "Single import. Host and session unverified. ANCS / ISO mapping pending.",
        "Import unique. Poste et session non vérifiés. Correspondance ANCS / ISO en attente.",
    ),
    "missing": ("Unavailable", "Indisponible"),
    "redaction": ("Redaction", "Masquage"),
    "sim": ("Simulated data", "Données simulées"),
    "real": ("Confidential", "Confidentiel"),
}


def details(row: Finding, t: dict[str, str]) -> list[str]:
    result = [
        (t["priority"] + " · " if row.priority and not row.duplicate_of else "")
        + t[row.status]
        + "   /   "
        + row.finding_id
        + "   /   "
        + (row.control or "—")
        + "   "
        + row.name
    ]
    for field in (
        "category",
        "severity",
        "original_status",
        "expected",
        "observed",
        "recommendation",
        "baseline",
        "collected",
        "duplicate_of",
        "review",
    ):
        value = getattr(row, field)
        if field == "observed" and (
            "result" in row.limitations
            or not value.strip()
            or value.strip().upper() == "-NODATA-"
        ):
            result.append(t["absent"])
        elif field == "observed" and row.default_used:
            result.append(t["fallback"] + " · " + value)
        elif field == "observed" and row.status == "review":
            result.append(t["legacy"])
        elif value or field in ("expected", "category"):
            result.append(t[field] + " · " + (value or "—"))
    if row.limitations:
        result.append(t["missing"] + " · " + ", ".join(row.limitations))
    return result


def pdf(
    a: Assessment, lang: str, t: dict[str, str], summary: list[str], rows: list[Finding]
) -> bytes:
    d = Surface(lang, a.simulated)
    d.c.setTitle(t["title"])

    def page() -> None:
        if d.y:
            d.c.showPage()
        d.box(0, 0, W, 60, NAVY)
        d.text(
            LEFT,
            36,
            "CyberAudit-TN    /    " + a.provider + "    /    " + d.tag,
            12,
            "#ffffff",
            True,
        )
        d.box(LEFT, 788, WIDTH, 1, LIGHT)
        d.text(LEFT, 806, "CSV SHA-256   " + a.source.sha256, 8, GRAY)
        d.text(530, 806, str(d.c.getPageNumber()), 9, TEAL)
        d.y = 88

    page()

    def block(lines: list[str]) -> None:
        for i, line in enumerate(lines):
            for part in d.lines(line, WIDTH - 64, 10):
                if d.y > 772:
                    page()
                d.text(LEFT, d.y, part, 10, TEAL if i == 0 else NAVY, i == 0)
                d.y += 14
        d.y += 12

    block(summary)
    for row in rows:
        if d.y > 680:
            page()
        block(details(row, t))
    d.c.save()
    return d.stream.getvalue()


def render(a: Assessment, lang: str) -> dict[str, bytes]:
    rows = sorted(a.findings, key=lambda r: (bool(r.duplicate_of), not r.priority))
    counts = Counter(r.status for r in rows if not r.duplicate_of)
    total = counts.total()
    files = {}
    views = {}
    for i, k in enumerate(("en", "fr")):
        t = {name: pair[i] for name, pair in LABELS.items()}
        summary = [
            f"{t['title']}   {total}     /     {t['duplicates']}   {len(rows) - total}",
            "CyberAudit-TN   /   "
            + "     ".join(f"{t[s]}   {n}" for s, n in sorted(counts.items())),
            f"{t['priority']}   {sum(r.priority and not r.duplicate_of for r in rows)}    /    {t['redaction']}   {a.redaction}",
            t["note"],
            t["language" if a.language_warning else "locale_note"],
        ]
        files[k + ".pdf"] = pdf(a, k, t, summary, rows)
        views[k] = (t, summary)
    template = Environment(
        loader=PackageLoader("cyberaudit.reporting"),
        autoescape=True,
        undefined=StrictUndefined,
    ).get_template("imported.html")
    files["audit.html"] = template.render(
        a=a,
        lang=lang,
        views=views,
        rows=rows,
        counts=counts,
        details=details,
        nonce=token_urlsafe(24),
        pdfs={k: b64encode(v).decode() for k, v in files.items()},
    ).encode()
    return files
