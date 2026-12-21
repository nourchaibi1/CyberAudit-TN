"""Build both translations from the same sanitized session."""

from base64 import b64encode
from collections import Counter
from secrets import token_urlsafe

from jinja2 import Environment, PackageLoader, StrictUndefined

from cyberaudit.reporting.pdf import GRAY, LEFT, LIGHT, NAVY, TEAL, WIDTH, H, Surface, W
from cyberaudit.reporting.translations import COLORS, messages
from cyberaudit.risk.engine import Register, Review
from cyberaudit.risk.pdf import draw
from cyberaudit.risk.report import RiskView

from .models import Dataset, Link, Observation

LABELS = {
    "controls": ("Distinct controls", "Contrôles distincts"),
    "mappings": ("Mappings", "Correspondances"),
    "boundary": (
        "Technical results establish neither regulatory compliance nor ISO certification.",
        "Les résultats techniques ne prouvent ni la conformité réglementaire ni la certification ISO.",
    ),
    "title": ("Windows assessment", "Évaluation Windows"),
    "provider": ("Provider", "Fournisseur"),
    "domain": ("Security category", "Catégorie de sécurité"),
    "framework": ("Framework", "Référentiel"),
    "state": ("Verification", "Vérification"),
    "distinct": ("Distinct records", "Enregistrements distincts"),
    "assessments": ("Reconciled assessments", "Évaluations rapprochées"),
    "raw": ("Source rows", "Lignes sources"),
    "duplicates": ("Exact duplicates", "Doublons exacts"),
    "conflicts": ("Conflict groups", "Groupes en conflit"),
    "conflict": ("Unresolved conflict", "Conflit à examiner"),
    "overlap": ("Possible overlap", "Recoupement possible"),
    "duplicate": ("Duplicate of", "Doublon de"),
    "source": ("Source verdict", "Verdict source"),
    "severity": ("Source severity", "Gravité source"),
    "basis": ("Collection", "Collecte"),
    "fallback": ("Baseline default, unverified", "Valeur par défaut non vérifiée"),
    "pending": ("Pending", "En attente"),
    "allrows": ("All", "Tous"),
    "reset": ("Reset", "Réinitialiser"),
    "sort": ("Sort", "Trier"),
    "totals": (
        "Charts exclude copies and count each conflict once for review. Filters show every source row. Possible overlaps remain separate.",
        "Les graphiques excluent les copies et comptent chaque conflit une fois pour revue. Les filtres affichent toutes les lignes. Les recoupements possibles restent séparés.",
    ),
    "warning": (
        "Check language-dependent results against local settings.",
        "Vérifier les résultats sensibles à la langue sur le poste.",
    ),
    "window": ("Authorized window", "Période autorisée"),
    "missing_value": (
        "No observation. Confirm the effective setting.",
        "Aucune observation. Vérifier le paramètre effectif.",
    ),
    "endtime": (
        "Collection end, individual time unavailable",
        "Fin de collecte, heure individuelle indisponible",
    ),
    "reason": ("Evidence relevance", "Pertinence de la preuve"),
    "bounds": ("Limitations", "Limites"),
    "applies": ("Applicability", "Applicabilité"),
    "review_link": ("Evidence links", "Liens de preuve"),
    "privacy": ("Asset and profile", "Poste et profil"),
    "unmapped": ("Unmapped", "Sans correspondance"),
    "followup": (
        "Check the applicable baseline and confirm effective settings with the owner.",
        "Vérifier le référentiel applicable et les paramètres effectifs avec le responsable.",
    ),
    "network": ("Network", "Réseau"),
    "endpoint": ("Endpoint", "Poste de travail"),
    "updates": ("Updates", "Mises à jour"),
    "data": ("Data protection", "Protection des données"),
    "identity": ("Identity", "Identité"),
    "logging": ("Logging", "Journalisation"),
    "access": ("Access", "Accès"),
    "providers": ("Native / HardeningKitty", "Natifs / HardeningKitty"),
    "approval_count": ("Verified", "Vérifiés"),
    "draft_count": ("Draft", "Brouillons"),
    "adapter": ("adapter", "adaptateur"),
    "none": ("Unredacted", "Sans masquage"),
    "row": ("Evidence ID", "Identifiant de preuve"),
    "asset_scope": ("Device and user profile", "Poste et profil utilisateur"),
    "normalized": ("Provider normalization", "Normalisation du fournisseur"),
}


def name(r: Observation, t: dict[str, str]) -> str:
    return t[r.control] if r.provider == "native" else r.name or "—"


DOMAIN_KEYS = {
    label.casefold(): key
    for key in (
        "network",
        "identity",
        "updates",
        "endpoint",
        "data",
        "logging",
        "access",
    )
    for label in (key, *LABELS[key])
}


def category(r: Observation, t: dict[str, str]) -> str:
    key = DOMAIN_KEYS.get(r.domain.strip().casefold())
    return t[key] if key else r.domain or "—"


def detail(r: Observation, t: dict[str, str]) -> list[tuple[str, str]]:
    guidance = r.recommendation or t["followup"]
    if r.provider == "native":
        guidance = t["action_" + r.status]
        if r.status in ("FAIL", "PARTIAL", "MANUAL_REVIEW"):
            guidance += " " + t["fix_" + r.control]
    values = [
        (t["expected"], r.expected or "—"),
        (
            t["fallback"]
            if "default" in r.limitations and r.observed.strip()
            else t["observed"],
            r.observed
            if r.observed.strip() and r.observed != "-NODATA-"
            else t["missing_value"],
        ),
        (t["source"], r.verdict or "—"),
        (t["severity"], r.severity),
        (t["normalized"], r.normalized),
        (t["recommend"], guidance),
        (
            t["basis"],
            r.provider
            + " "
            + r.version
            + " · "
            + r.scope
            + " · "
            + r.collected.isoformat()
            + (" · " + t["endtime"] if r.time_basis == "collection-end" else ""),
        ),
        (t["row"], r.uid),
        (t["bounds"], ", ".join(r.limitations)),
        (t["conflict"], r.conflict),
        (t["duplicate"], r.duplicate_of),
        (t["overlap"], r.overlap),
    ]
    return [(k, v) for k, v in values if v]


def link_title(link: Link, t: dict[str, str]) -> str:
    return (
        f"{link.framework} {link.ref} · p. {link.pages} · {link.id} · "
        + t["verified" if link.verified else "draft"]
    )


class View:
    def details(self, link: Link) -> list[tuple[str, str]]:
        fr = self.lang == "fr"
        reason, limits, applies = (
            link.french
            if fr and link.french
            else (link.rationale, link.limits, link.applicability)
        )
        return [
            (self.t[k], value)
            for k, value in (
                ("framework", link.summary[int(fr)] if link.summary else ""),
                ("reason", reason),
                ("bounds", limits),
                ("applies", applies),
            )
            if value
        ]

    def __init__(self, b: Dataset, lang: str, register: Register | None = None):
        self.lang = lang
        t = self.t = messages(lang) | {
            k: v[int(lang == "fr")] for k, v in LABELS.items()
        }
        self.risk = RiskView(register or Register(b), lang, t)
        self.rows = sorted(b.rows, key=lambda r: (bool(r.duplicate_of), not r.priority))
        counted = b.assessments
        self.total = len(counted)
        self.counts = Counter(r.status for r in counted)
        self.domains = Counter(category(r, t) for r in counted)
        self.priority = [r for r in counted if r.priority]
        self.metrics = [
            (t["assessments"], len(counted)),
            (
                t["providers"],
                str(sum(r.provider == "native" for r in b.rows))
                + " / "
                + str(sum(r.provider == "hardeningkitty" for r in b.rows)),
            ),
            (t["duplicates"], len(b.rows) - len(b.counted)),
            (t["conflicts"], len({r.conflict for r in counted if r.conflict})),
        ]
        self.links = {link.id: link for row in counted for link in row.links}
        self.links = dict(
            sorted(self.links.items(), key=lambda item: (item[1].framework, item[0]))
        )
        self.frameworks = {}
        for framework in ("ANCS", "ISO"):
            links = [
                link for link in self.links.values() if link.framework == framework
            ]
            verified = sum(link.verified for link in links)
            self.frameworks[framework] = (
                f"{t['controls']} {len({link.ref for link in links})} · {t['mappings']} {len(links)} · "
                f"{verified} {t['approval_count']} · {len(links) - verified} {t['draft_count']}"
                + (" · " + t["pending"] if not links else "")
            )
        self.notes = [
            f"{len(b.counted)} · {t['distinct']}. " + t["totals"],
            t["end"],
            t["boundary"],
        ]
        if b.language_warning:
            self.notes.append(t["warning"])
        self.meta = (
            [
                t["privacy"] + " · " + b.asset + " / " + b.profile,
                "Session · " + b.session,
                t["window"] + " · " + b.start.isoformat() + " / " + b.end.isoformat(),
                t["redaction"] + " · " + t[b.redaction],
                *(
                    [
                        "HardeningKitty · "
                        + t["adapter"]
                        + " "
                        + b.adapter
                        + " · SHA-256 "
                        + b.baseline
                    ]
                    if "hardeningkitty" in b.fingerprints
                    else []
                ),
            ]
            + [k + " · SHA-256 " + v for k, v in b.fingerprints.items()]
            + [t["integrityNote"]]
        )


def pdf(
    b: Dataset,
    v: View,
    sections: frozenset[str] = frozenset(("technical", "risk", "mapping")),
) -> bytes:
    d = Surface(v.lang, b.simulated)
    t = v.t
    d.c.setTitle(t["title"])

    def page() -> None:
        if d.y:
            d.c.showPage()
        d.box(0, 0, W, 55, NAVY)
        d.text(LEFT, 34, "CyberAudit-TN   /   " + t["title"], 13, "#ffffff", True)
        d.text(410, 34, d.tag, 10, "#77e0cf", True)
        d.box(LEFT, 789, WIDTH, 1, LIGHT)
        d.text(LEFT, 807, b.session, 8, GRAY)
        d.text(520, 807, str(d.c.getPageNumber()), 9, TEAL, True)
        d.y = 82

    def line(value: str, bold: bool = False) -> None:
        for part in d.lines(
            value, WIDTH - 60 if bold else WIDTH - 8, 10 if bold else 9
        ):
            if d.y > 773:
                page()
            d.text(LEFT, d.y, part, 10 if bold else 9, TEAL if bold else NAVY, bold)
            d.y += 14

    def heading(value: str) -> None:
        if d.y > 706:
            page()
        d.y += 8
        line(value, True)

    page()
    for i, (k, n) in enumerate(v.metrics):
        x = LEFT + i * WIDTH / 4
        d.box(x, 73, WIDTH / 4 - 5, 60, LIGHT)
        d.text(x + 7, 92, k, 8, GRAY)
        d.text(x + 7, 121, str(n), 19, NAVY, True)
    d.y = 150
    heading(t["distribution"])
    for status, n in v.counts.most_common():
        d.text(LEFT, d.y, t[status], 9)
        d.box(LEFT + 175, d.y - 7, 285, 7, LIGHT)
        d.box(LEFT + 175, d.y - 7, 285 * n / v.total, 7, COLORS[status])
        d.text(LEFT + 475, d.y, str(n), 9, TEAL, True)
        d.y += 17
    heading(t["domain"])
    line("     /     ".join(f"{k}   {n}" for k, n in v.domains.most_common()))
    heading(t["review_link"])
    line("ANCS v3.1   " + v.frameworks["ANCS"])
    line("ISO/IEC 27001:2022   " + v.frameworks["ISO"])
    d.y += 8
    for value in v.notes + v.meta:
        line(value)
    heading(t["priority"] + "    " + str(len(v.priority)))
    for r in v.priority:
        line(name(r, t) + " · " + t[r.status])
    if "risk" in sections:
        draw(d, v.risk, page, line)
    if "technical" in sections:
        page()
    for r in v.rows if "technical" in sections else []:
        if d.y > 570:
            page()
        heading(t[r.status] + "    /    " + r.control + "   " + name(r, t))
        line(category(r, t))
        for k, value in detail(r, t):
            line(k + " · " + value)
        for link in r.links:
            if d.y > 773:
                page()
            if "mapping" in sections:
                d.c.linkRect(
                    "",
                    link.id,
                    (LEFT, H - d.y - 3, LEFT + WIDTH, H - d.y + 10),
                    thickness=0,
                )
            line(link_title(link, t), True)
    if v.links and "mapping" in sections:
        page()
        heading(t["review_link"] + "   /   " + t["MANUAL_REVIEW"])
    for link in v.links.values() if "mapping" in sections else []:
        if d.y > 665:
            page()
        d.c.bookmarkHorizontalAbsolute(link.id, H - d.y + 10)
        heading(link_title(link, t))
        for label, value in v.details(link):
            line(label + " · " + value)
    d.c.save()
    return d.stream.getvalue()


def render(
    b: Dataset,
    lang: str,
    review: Review | None = None,
    sections: frozenset[str] = frozenset(("technical", "risk", "mapping")),
) -> dict[str, bytes]:
    register = Register(b, review)
    views = [View(b, k, register) for k in ("fr", "en")]
    pdfs = {v.lang: pdf(b, v, sections) for v in views}
    template = Environment(
        loader=PackageLoader("cyberaudit.reporting"),
        autoescape=True,
        undefined=StrictUndefined,
    ).get_template("unified.html")
    html = template.render(
        b=b,
        views=views,
        sections=sections,
        lang=lang,
        detail=detail,
        category=category,
        name=name,
        link_title=link_title,
        colors=COLORS,
        nonce=token_urlsafe(24),
        pdfs={k: b64encode(data).decode() for k, data in pdfs.items()},
    )
    return {
        "audit.html": html.encode(),
        **{k + ".pdf": data for k, data in pdfs.items()},
    }
