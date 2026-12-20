"""Original review notes for the locally checked French edition. No standard text."""

SOURCE = "1abd075cda1ea0016b0c90bba3d7fd694dbdc93319fa1c298cd0c47683660db3"
EDITION = "ISO/IEC 27001:2022 Annex A"
NATIVE = ("0.6.0", "0.7.0", "0.8.0.dev0", "0.8.0")

# Printed page and review question in each language.
CONTROLS = {
    "A.8.2": (
        17,
        "Who can exercise elevated privileges?",
        "Qui peut exercer des privilèges élevés ?",
    ),
    "A.8.5": (
        17,
        "How does sign-in enforce access policy?",
        "Comment la connexion applique-t-elle la politique d’accès ?",
    ),
    "A.8.7": (
        17,
        "How are users and devices protected from malicious code?",
        "Comment protège-t-on les personnes et les postes du code malveillant ?",
    ),
    "A.8.8": (
        17,
        "How are exposures identified and corrected?",
        "Comment repère-t-on et corrige-t-on les vulnérabilités ?",
    ),
    "A.8.9": (
        18,
        "How are secure settings defined and kept current?",
        "Comment définit-on et révise-t-on les paramètres de sécurité ?",
    ),
    "A.8.15": (
        18,
        "Can investigators rely on recorded events?",
        "Les enquêteurs peuvent-ils se fier aux événements enregistrés ?",
    ),
    "A.8.20": (
        19,
        "How is network traffic controlled?",
        "Comment maîtrise-t-on les flux réseau ?",
    ),
    "A.8.24": (
        19,
        "How are encryption and key handling governed?",
        "Quelles règles encadrent le chiffrement et la gestion des clés ?",
    ),
}

# ID, assessment, reference, rationale (EN/FR), limits (EN/FR).
WINDOWS = (
    (
        "ISO001",
        "win-defender",
        "A.8.7",
        "Check Defender protection on the endpoint.",
        "Examiner la protection Defender du poste.",
        "Detection quality and staff awareness need separate evidence.",
        "Vérifier séparément la détection et la sensibilisation.",
    ),
    (
        "ISO002",
        "win-firewall",
        "A.8.20",
        "Firewall profiles indicate host filtering posture.",
        "Les profils du pare-feu renseignent sur le filtrage local.",
        "Review actual rules and upstream filtering separately.",
        "Examiner aussi les règles et le filtrage en amont.",
    ),
    (
        "ISO003",
        "win-smb1",
        "A.8.9",
        "Compare legacy SMB availability with the approved build.",
        "Comparer la disponibilité de SMB ancien à la configuration approuvée.",
        "Exceptions and configuration history are unknown.",
        "Les dérogations et l’historique restent à vérifier.",
    ),
    (
        "ISO004",
        "win-rdp",
        "A.8.9",
        "Compare remote desktop settings with the device baseline.",
        "Comparer les paramètres du bureau à distance au profil de référence.",
        "Approval and network reachability remain unknown.",
        "Vérifier l’autorisation et l’accessibilité réseau.",
    ),
    (
        "ISO005",
        "win-uac",
        "A.8.2",
        "UAC settings inform review of local elevation.",
        "Les paramètres UAC éclairent la revue des élévations locales.",
        "Check actual prompts and authorized use.",
        "Vérifier les invites réelles et les usages autorisés.",
    ),
    (
        "ISO006",
        "win-local-admins",
        "A.8.2",
        "Compare administrator membership with authorized roles.",
        "Comparer les administrateurs locaux aux rôles autorisés.",
        "Nested groups and business need require review.",
        "Examiner les groupes imbriqués et les besoins métier.",
    ),
    (
        "ISO007",
        "win-password-policy",
        "A.8.5",
        "Compare local password rules with sign-in requirements.",
        "Comparer les règles locales de mot de passe aux exigences de connexion.",
        "Domain overrides and other factors are outside this check.",
        "Vérifier les priorités du domaine et les autres facteurs.",
    ),
    (
        "ISO008",
        "win-lockout-policy",
        "A.8.5",
        "Lockout settings indicate limits on repeated sign-in failures.",
        "Le verrouillage renseigne sur la limitation des échecs de connexion.",
        "Effective domain rules and recovery procedures need review.",
        "Examiner les règles effectives du domaine et la récupération.",
    ),
    (
        "ISO009",
        "win-bitlocker",
        "A.8.24",
        "Review BitLocker protection for assessed volumes.",
        "Examiner la protection BitLocker des volumes évalués.",
        "Key custody and recovery are untested.",
        "La garde et la récupération des clés restent à tester.",
    ),
    (
        "ISO010",
        "win-updates",
        "A.8.8",
        "Update settings indicate one route for applying fixes.",
        "Les paramètres de mise à jour indiquent un moyen de correction.",
        "Review exposure, installed fixes and remediation times.",
        "Vérifier l’exposition, les correctifs installés et les délais.",
    ),
)

# Independent ISO references for the same provider observations.
OFFICE = {
    "HK01": ("ISO011", "A.8.7"),
    "HK02": ("ISO012", "A.8.7"),
    "HK03": ("ISO013", "A.8.7"),
    "HK04": ("ISO014", "A.8.9"),
    "HK05": ("ISO015", "A.8.15"),
}


def french(key: str) -> tuple[str, str, str]:
    if key == "HK04":
        return (
            "Comparer la règle de macros Excel au profil de référence.",
            "Vérifier l’inventaire, les changements et les revues.",
            "Excel 16 avec configuration de référence documentée.",
        )
    if key == "HK05":
        return (
            "La stratégie indique si la journalisation des blocs de script est configurée.",
            "Vérifier la collecte, la conservation, la protection et l’analyse.",
            "Profil Windows PowerShell où cette collecte est autorisée.",
        )
    app = {"HK01": "Excel", "HK02": "PowerPoint", "HK03": "Word"}[key]
    return (
        f"La règle {app} vise les macros des fichiers provenant d’Internet.",
        "Vérifier l’application effective, les autres vecteurs et la sensibilisation.",
        f"Profil Windows géré avec {app} 16.",
    )
