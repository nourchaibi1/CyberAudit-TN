"""Assessment prompts indexed by NIST CSWP 29, Appendix A."""

SOURCE = "https://doi.org/10.6028/NIST.CSWP.29"
FUNCTIONS = {
    "GV": ["Govern", "Gouverner"],
    "ID": ["Identify", "Identifier"],
    "PR": ["Protect", "Protéger"],
    "DE": ["Detect", "Détecter"],
    "RS": ["Respond", "Répondre"],
    "RC": ["Recover", "Rétablir"],
}
EXPLANATIONS = {
    "GV.OC-01": [
        "Connect mission goals to risk decisions",
        "Relier les décisions de risque à la mission",
    ],
    "GV.OC-02": [
        "Identify the security needs of interested parties",
        "Recenser les besoins de sécurité des parties prenantes",
    ],
    "GV.OC-03": [
        "Track binding obligations including privacy",
        "Suivre les obligations, y compris de confidentialité",
    ],
    "GV.OC-04": [
        "List services that stakeholders depend on",
        "Lister les services essentiels pour les tiers",
    ],
    "GV.OC-05": [
        "Identify services the organization relies on",
        "Identifier les services dont dépend l’organisation",
    ],
    "GV.RM-01": [
        "Agree on measurable risk goals",
        "Convenir d’objectifs de risque mesurables",
    ],
    "GV.RM-02": [
        "Set and communicate risk limits",
        "Fixer et diffuser les limites de risque",
    ],
    "GV.RM-03": [
        "Include cyber risks in enterprise decisions",
        "Intégrer le risque cyber aux décisions globales",
    ],
    "GV.RM-04": [
        "Define when each response is appropriate",
        "Préciser quand choisir chaque traitement",
    ],
    "GV.RM-05": [
        "Provide escalation channels across partners",
        "Organiser la remontée des risques avec les partenaires",
    ],
    "GV.RM-06": [
        "Use one method to rank and record risks",
        "Utiliser une méthode commune de classement des risques",
    ],
    "GV.RM-07": [
        "Consider gains alongside losses",
        "Examiner les gains possibles avec les pertes",
    ],
    "GV.RR-01": [
        "Hold leaders accountable for security culture",
        "Confier à la direction la culture de sécurité",
    ],
    "GV.RR-02": [
        "Assign and communicate decision rights",
        "Attribuer et diffuser les pouvoirs de décision",
    ],
    "GV.RR-03": [
        "Match resources to assigned duties",
        "Adapter les moyens aux responsabilités",
    ],
    "GV.RR-04": [
        "Embed safeguards in employment practices",
        "Intégrer la sécurité aux pratiques RH",
    ],
    "GV.PO-01": [
        "Apply policy across the organization",
        "Appliquer une politique adaptée à l’organisation",
    ],
    "GV.PO-02": [
        "Review and distribute policy after changes",
        "Réviser et diffuser la politique après changement",
    ],
    "GV.OV-01": [
        "Compare actual outcomes to risk goals",
        "Comparer les résultats aux objectifs de risque",
    ],
    "GV.OV-02": [
        "Adjust strategy to new requirements",
        "Adapter la stratégie aux nouvelles exigences",
    ],
    "GV.OV-03": [
        "Use performance reviews to guide changes",
        "Guider les ajustements par les résultats mesurés",
    ],
    "GV.SC-01": [
        "Agree on supplier risk processes",
        "Définir les processus de gestion des risques fournisseurs",
    ],
    "GV.SC-02": [
        "Coordinate security duties with partners",
        "Coordonner les responsabilités avec les partenaires",
    ],
    "GV.SC-03": [
        "Include supply risks in broader risk reviews",
        "Intégrer les risques fournisseurs aux revues globales",
    ],
    "GV.SC-04": [
        "Rank suppliers by business dependency",
        "Classer les fournisseurs par dépendance métier",
    ],
    "GV.SC-05": [
        "Put security requirements into agreements",
        "Inscrire les exigences de sécurité aux contrats",
    ],
    "GV.SC-06": [
        "Check supplier risks before engagement",
        "Vérifier les risques avant engagement",
    ],
    "GV.SC-07": [
        "Revisit supplier exposure throughout the relationship",
        "Réévaluer les risques pendant la relation",
    ],
    "GV.SC-08": [
        "Include key partners in incident planning",
        "Associer les partenaires clés aux plans de crise",
    ],
    "GV.SC-09": [
        "Monitor product safeguards throughout use",
        "Suivre les protections des produits pendant leur usage",
    ],
    "GV.SC-10": [
        "Plan secure access and data handover at exit",
        "Prévoir la fin des accès et le transfert des données",
    ],
    "ID.AM-01": [
        "Reconcile devices with the hardware register",
        "Rapprocher les appareils du registre matériel",
    ],
    "ID.AM-02": [
        "Track managed software, systems and services",
        "Suivre les logiciels, systèmes et services gérés",
    ],
    "ID.AM-03": [
        "Document permitted internal and external flows",
        "Documenter les flux autorisés internes et externes",
    ],
    "ID.AM-04": [
        "List outsourced services and providers",
        "Lister les services externalisés et prestataires",
    ],
    "ID.AM-05": [
        "Rank assets by mission impact and classification",
        "Classer les actifs selon la mission et leur sensibilité",
    ],
    "ID.AM-07": [
        "Track selected datasets and their metadata",
        "Suivre les jeux de données retenus et leurs métadonnées",
    ],
    "ID.AM-08": [
        "Manage assets from acquisition to disposal",
        "Gérer les actifs de l’acquisition au retrait",
    ],
    "ID.RA-01": [
        "Confirm and log weaknesses by asset",
        "Confirmer et consigner les faiblesses par actif",
    ],
    "ID.RA-02": [
        "Use trusted intelligence feeds",
        "Exploiter des sources fiables sur les menaces",
    ],
    "ID.RA-03": [
        "Record threats inside and outside the organization",
        "Consigner les menaces internes et externes",
    ],
    "ID.RA-04": [
        "Estimate how likely threats are and what they could cost",
        "Estimer la vraisemblance et les pertes possibles",
    ],
    "ID.RA-05": [
        "Combine threats and weaknesses to assess inherent risk",
        "Croiser menaces et faiblesses pour évaluer le risque inhérent",
    ],
    "ID.RA-06": [
        "Choose and track responses in priority order",
        "Choisir et suivre les traitements par priorité",
    ],
    "ID.RA-07": [
        "Document risk when approving exceptions or changes",
        "Consigner le risque des changements et dérogations",
    ],
    "ID.RA-08": [
        "Handle incoming vulnerability reports",
        "Traiter les signalements de vulnérabilités",
    ],
    "ID.RA-09": [
        "Verify product origins before deployment",
        "Vérifier la provenance des produits avant déploiement",
    ],
    "ID.RA-10": [
        "Assess key suppliers before acquisition",
        "Évaluer les fournisseurs clés avant achat",
    ],
    "ID.IM-01": [
        "Turn evaluation findings into actions",
        "Transformer les constats en actions",
    ],
    "ID.IM-02": [
        "Use exercises with partners to improve practice",
        "Exploiter les exercices avec les partenaires",
    ],
    "ID.IM-03": [
        "Capture lessons from daily operations",
        "Tirer des leçons des opérations courantes",
    ],
    "ID.IM-04": [
        "Keep response plans usable and communicated",
        "Tenir à jour et diffuser les plans de réponse",
    ],
    "PR.AA-01": [
        "Manage credentials for people, services and devices",
        "Gérer les identifiants des personnes, services et appareils",
    ],
    "PR.AA-02": [
        "Bind credentials to verified identities",
        "Associer les identifiants aux identités vérifiées",
    ],
    "PR.AA-03": [
        "Verify identities before granting access",
        "Authentifier les identités avant accès",
    ],
    "PR.AA-04": [
        "Protect identity claims during exchange and verification",
        "Protéger les assertions lors des échanges et contrôles",
    ],
    "PR.AA-05": [
        "Review permissions against job needs and incompatible roles",
        "Comparer les droits aux besoins et aux rôles incompatibles",
    ],
    "PR.AA-06": [
        "Control and monitor entry to facilities",
        "Contrôler et surveiller les entrées sur site",
    ],
    "PR.AT-01": [
        "Prepare staff for routine security decisions",
        "Préparer le personnel aux décisions courantes",
    ],
    "PR.AT-02": [
        "Teach specialists the safeguards their jobs require",
        "Former les spécialistes aux mesures liées à leur métier",
    ],
    "PR.DS-01": [
        "Prevent disclosure, loss or corruption in storage",
        "Prévenir divulgation, perte ou altération en stockage",
    ],
    "PR.DS-02": [
        "Protect data throughout transfer",
        "Protéger les données durant le transfert",
    ],
    "PR.DS-10": [
        "Protect data while applications process it",
        "Protéger les données pendant leur traitement",
    ],
    "PR.DS-11": [
        "Maintain secure copies and test recovery",
        "Protéger les copies et tester la restauration",
    ],
    "PR.PS-01": [
        "Apply and maintain approved settings",
        "Appliquer et maintenir les paramètres approuvés",
    ],
    "PR.PS-02": [
        "Update or retire software based on risk",
        "Mettre à jour ou retirer les logiciels selon le risque",
    ],
    "PR.PS-03": [
        "Replace or retire devices based on risk",
        "Remplacer ou retirer les appareils selon le risque",
    ],
    "PR.PS-04": [
        "Make relevant logs available for monitoring",
        "Rendre les journaux utiles accessibles à la surveillance",
    ],
    "PR.PS-05": [
        "Restrict installation and execution to approved software",
        "Limiter installation et exécution aux logiciels autorisés",
    ],
    "PR.PS-06": [
        "Build security checks into development",
        "Intégrer des contrôles de sécurité au développement",
    ],
    "PR.IR-01": [
        "Prevent unauthorized entry into networks and environments",
        "Bloquer les accès réseau et environnements non autorisés",
    ],
    "PR.IR-02": [
        "Protect equipment from environmental hazards",
        "Protéger les équipements contre les aléas physiques",
    ],
    "PR.IR-03": [
        "Maintain service in adverse conditions",
        "Maintenir le service en conditions dégradées",
    ],
    "PR.IR-04": [
        "Plan capacity to meet availability needs",
        "Prévoir les ressources nécessaires à la disponibilité",
    ],
    "DE.CM-01": [
        "Watch network services for unusual events",
        "Surveiller les anomalies des services réseau",
    ],
    "DE.CM-02": [
        "Detect unusual activity around facilities",
        "Détecter les activités inhabituelles sur site",
    ],
    "DE.CM-03": [
        "Monitor staff and system use for anomalies",
        "Surveiller les anomalies d’usage des systèmes",
    ],
    "DE.CM-06": [
        "Check provider activities for adverse events",
        "Repérer les événements indésirables chez les prestataires",
    ],
    "DE.CM-09": [
        "Monitor software, devices and data for anomalies",
        "Surveiller les anomalies des logiciels, appareils et données",
    ],
    "DE.AE-02": [
        "Investigate the activities behind alerts",
        "Enquêter sur les activités à l’origine des alertes",
    ],
    "DE.AE-03": [
        "Link observations across sources",
        "Relier les observations de plusieurs sources",
    ],
    "DE.AE-04": [
        "Estimate affected services and possible harm",
        "Estimer les services touchés et les préjudices possibles",
    ],
    "DE.AE-06": [
        "Send findings to authorized responders",
        "Transmettre les constats aux intervenants autorisés",
    ],
    "DE.AE-07": [
        "Use threat intelligence to interpret events",
        "Interpréter les événements avec les renseignements disponibles",
    ],
    "DE.AE-08": [
        "Apply agreed thresholds to declare incidents",
        "Déclarer les incidents selon les critères convenus",
    ],
    "RS.MA-01": [
        "Activate the response plan with relevant partners",
        "Déclencher la réponse avec les partenaires concernés",
    ],
    "RS.MA-02": [
        "Validate and triage incoming incident reports",
        "Valider et trier les signalements entrants",
    ],
    "RS.MA-03": [
        "Assign a category and response priority",
        "Attribuer une catégorie et une priorité de réponse",
    ],
    "RS.MA-04": [
        "Escalate when decisions require more authority",
        "Alerter le niveau de décision requis",
    ],
    "RS.MA-05": [
        "Check readiness criteria before recovery",
        "Vérifier les critères de reprise avant activation",
    ],
    "RS.AN-03": [
        "Reconstruct events and identify underlying causes",
        "Reconstituer les faits et rechercher les causes",
    ],
    "RS.AN-06": [
        "Preserve the origin and integrity of investigation notes",
        "Préserver la provenance et l’intégrité du journal d’enquête",
    ],
    "RS.AN-07": [
        "Collect and preserve incident records and metadata",
        "Recueillir et conserver les données et métadonnées",
    ],
    "RS.AN-08": [
        "Validate the extent of the incident",
        "Confirmer l’étendue de l’incident",
    ],
    "RS.CO-02": [
        "Notify affected parties under agreed rules",
        "Avertir les parties concernées selon les règles",
    ],
    "RS.CO-03": [
        "Share relevant details with designated contacts",
        "Partager les détails utiles avec les contacts désignés",
    ],
    "RS.MI-01": [
        "Limit incident spread and damage",
        "Limiter la propagation et les dommages",
    ],
    "RS.MI-02": [
        "Remove remaining causes of compromise",
        "Éliminer les causes persistantes de compromission",
    ],
    "RC.RP-01": [
        "Start recovery when the response plan calls for it",
        "Lancer la reprise au moment prévu par le plan",
    ],
    "RC.RP-02": [
        "Set recovery scope and sequence the work",
        "Délimiter la reprise et ordonner les actions",
    ],
    "RC.RP-03": [
        "Check restoration sources before use",
        "Vérifier les sources de restauration avant usage",
    ],
    "RC.RP-04": [
        "Restore critical functions with safeguards in place",
        "Rétablir les fonctions essentielles avec leurs protections",
    ],
    "RC.RP-05": [
        "Confirm integrity and normal operation after restoration",
        "Confirmer intégrité et bon fonctionnement après restauration",
    ],
    "RC.RP-06": [
        "Close recovery against criteria and complete records",
        "Clore la reprise selon les critères et finaliser le dossier",
    ],
    "RC.CO-03": [
        "Keep stakeholders informed of restored capabilities",
        "Informer les parties des capacités rétablies",
    ],
    "RC.CO-04": [
        "Use approved channels for public updates",
        "Utiliser les canaux approuvés pour informer le public",
    ],
}
CORE = {
    key: dict(
        topic=topic,
        explanation=EXPLANATIONS[key],
        evidence=evidence,
        source=SOURCE + " · A · " + key,
        status="pending",
        questions=[
            f"Who checks this practice? What did the last review of {evidence[0].lower()} show?",
            "Qui vérifie cette pratique ? Que montre le dernier examen des pièces suivantes ?",
        ],
    )
    for key, topic, evidence in [
        (
            "GV.OC-01",
            ["Mission and risk", "Mission et risque"],
            ["Service map and obligations", "Carte des services et obligations"],
        ),
        (
            "GV.OC-02",
            ["Stakeholder expectations", "Attentes des parties prenantes"],
            ["Service map and obligations", "Carte des services et obligations"],
        ),
        (
            "GV.OC-03",
            ["Legal and contractual duties", "Obligations légales et contractuelles"],
            ["Service map and obligations", "Carte des services et obligations"],
        ),
        (
            "GV.OC-04",
            ["Services others rely on", "Services essentiels aux tiers"],
            ["Service map and obligations", "Carte des services et obligations"],
        ),
        (
            "GV.OC-05",
            ["External dependencies", "Dépendances externes"],
            ["Service map and obligations", "Carte des services et obligations"],
        ),
        (
            "GV.RM-01",
            ["Agreed risk goals", "Objectifs de risque convenus"],
            ["Risk policy and decisions", "Politique de risque et décisions"],
        ),
        (
            "GV.RM-02",
            ["Risk appetite and limits", "Appétence et seuils de risque"],
            ["Risk policy and decisions", "Politique de risque et décisions"],
        ),
        (
            "GV.RM-03",
            ["Enterprise risk integration", "Intégration aux risques globaux"],
            ["Risk policy and decisions", "Politique de risque et décisions"],
        ),
        (
            "GV.RM-04",
            ["Risk response strategy", "Stratégie de traitement"],
            ["Risk policy and decisions", "Politique de risque et décisions"],
        ),
        (
            "GV.RM-05",
            ["Risk communication channels", "Canaux de communication des risques"],
            ["Risk policy and decisions", "Politique de risque et décisions"],
        ),
        (
            "GV.RM-06",
            ["Consistent scoring method", "Méthode de cotation commune"],
            ["Risk policy and decisions", "Politique de risque et décisions"],
        ),
        (
            "GV.RM-07",
            ["Strategic opportunities", "Occasions stratégiques"],
            ["Risk policy and decisions", "Politique de risque et décisions"],
        ),
        (
            "GV.RR-01",
            ["Leadership accountability", "Responsabilité de la direction"],
            ["Role descriptions and budgets", "Fiches de poste et budgets"],
        ),
        (
            "GV.RR-02",
            ["Assigned authority", "Pouvoirs attribués"],
            ["Role descriptions and budgets", "Fiches de poste et budgets"],
        ),
        (
            "GV.RR-03",
            ["Adequate resources", "Ressources adaptées"],
            ["Role descriptions and budgets", "Fiches de poste et budgets"],
        ),
        (
            "GV.RR-04",
            ["Security in HR practices", "Sécurité des pratiques RH"],
            ["Role descriptions and budgets", "Fiches de poste et budgets"],
        ),
        (
            "GV.PO-01",
            ["Policy aligned with context", "Politique adaptée au contexte"],
            ["Approved policy versions", "Versions approuvées"],
        ),
        (
            "GV.PO-02",
            ["Policy updates and enforcement", "Mise à jour et application"],
            ["Approved policy versions", "Versions approuvées"],
        ),
        (
            "GV.OV-01",
            ["Results against strategy", "Résultats face à la stratégie"],
            ["Management minutes", "Comptes rendus de direction"],
        ),
        (
            "GV.OV-02",
            ["Strategy adjustments", "Ajustement de la stratégie"],
            ["Management minutes", "Comptes rendus de direction"],
        ),
        (
            "GV.OV-03",
            ["Performance review", "Revue des performances"],
            ["Management minutes", "Comptes rendus de direction"],
        ),
        (
            "GV.SC-01",
            ["Supply chain risk program", "Gestion des risques fournisseurs"],
            ["Supplier files and contracts", "Dossiers fournisseurs et contrats"],
        ),
        (
            "GV.SC-02",
            ["Partner responsibilities", "Responsabilités des partenaires"],
            ["Supplier files and contracts", "Dossiers fournisseurs et contrats"],
        ),
        (
            "GV.SC-03",
            ["Supplier risk integration", "Intégration du risque fournisseur"],
            ["Supplier files and contracts", "Dossiers fournisseurs et contrats"],
        ),
        (
            "GV.SC-04",
            ["Supplier criticality", "Criticité des fournisseurs"],
            ["Supplier files and contracts", "Dossiers fournisseurs et contrats"],
        ),
        (
            "GV.SC-05",
            ["Contract safeguards", "Exigences contractuelles"],
            ["Supplier files and contracts", "Dossiers fournisseurs et contrats"],
        ),
        (
            "GV.SC-06",
            ["Precontract checks", "Vérifications avant contrat"],
            ["Supplier files and contracts", "Dossiers fournisseurs et contrats"],
        ),
        (
            "GV.SC-07",
            ["Supplier risk monitoring", "Suivi des risques fournisseurs"],
            ["Supplier files and contracts", "Dossiers fournisseurs et contrats"],
        ),
        (
            "GV.SC-08",
            ["Joint incident exercises", "Exercices conjoints de crise"],
            ["Supplier files and contracts", "Dossiers fournisseurs et contrats"],
        ),
        (
            "GV.SC-09",
            ["Product lifecycle safeguards", "Protection du cycle de vie des produits"],
            ["Supplier files and contracts", "Dossiers fournisseurs et contrats"],
        ),
        (
            "GV.SC-10",
            ["End of contract risks", "Risques en fin de contrat"],
            ["Supplier files and contracts", "Dossiers fournisseurs et contrats"],
        ),
        (
            "ID.AM-01",
            ["Hardware inventory", "Inventaire matériel"],
            ["Dated asset records and diagrams", "Registres datés et schémas"],
        ),
        (
            "ID.AM-02",
            ["Software and service inventory", "Inventaire des logiciels et services"],
            ["Dated asset records and diagrams", "Registres datés et schémas"],
        ),
        (
            "ID.AM-03",
            ["Authorized network flows", "Flux réseau autorisés"],
            ["Dated asset records and diagrams", "Registres datés et schémas"],
        ),
        (
            "ID.AM-04",
            ["Supplier services", "Services des fournisseurs"],
            ["Dated asset records and diagrams", "Registres datés et schémas"],
        ),
        (
            "ID.AM-05",
            ["Asset importance", "Importance des actifs"],
            ["Dated asset records and diagrams", "Registres datés et schémas"],
        ),
        (
            "ID.AM-07",
            ["Data and metadata inventory", "Inventaire des données et métadonnées"],
            ["Dated asset records and diagrams", "Registres datés et schémas"],
        ),
        (
            "ID.AM-08",
            ["Asset lifecycle", "Cycle de vie des actifs"],
            ["Dated asset records and diagrams", "Registres datés et schémas"],
        ),
        (
            "ID.RA-01",
            ["Verified vulnerabilities", "Vulnérabilités vérifiées"],
            [
                "Risk register and review files",
                "Registre des risques et dossiers de revue",
            ],
        ),
        (
            "ID.RA-02",
            ["Threat intelligence sources", "Sources de renseignement sur les menaces"],
            [
                "Risk register and review files",
                "Registre des risques et dossiers de revue",
            ],
        ),
        (
            "ID.RA-03",
            ["Internal and external threats", "Menaces internes et externes"],
            [
                "Risk register and review files",
                "Registre des risques et dossiers de revue",
            ],
        ),
        (
            "ID.RA-04",
            ["Likelihood and consequences", "Vraisemblance et conséquences"],
            [
                "Risk register and review files",
                "Registre des risques et dossiers de revue",
            ],
        ),
        (
            "ID.RA-05",
            ["Inherent risk analysis", "Analyse du risque inhérent"],
            [
                "Risk register and review files",
                "Registre des risques et dossiers de revue",
            ],
        ),
        (
            "ID.RA-06",
            ["Prioritized risk responses", "Traitements priorisés"],
            [
                "Risk register and review files",
                "Registre des risques et dossiers de revue",
            ],
        ),
        (
            "ID.RA-07",
            ["Changes and exceptions", "Changements et dérogations"],
            [
                "Risk register and review files",
                "Registre des risques et dossiers de revue",
            ],
        ),
        (
            "ID.RA-08",
            ["Vulnerability disclosures", "Signalements de vulnérabilités"],
            [
                "Risk register and review files",
                "Registre des risques et dossiers de revue",
            ],
        ),
        (
            "ID.RA-09",
            ["Product authenticity before use", "Authenticité avant utilisation"],
            [
                "Risk register and review files",
                "Registre des risques et dossiers de revue",
            ],
        ),
        (
            "ID.RA-10",
            [
                "Critical supplier screening",
                "Évaluation préalable des fournisseurs critiques",
            ],
            [
                "Risk register and review files",
                "Registre des risques et dossiers de revue",
            ],
        ),
        (
            "ID.IM-01",
            ["Lessons from evaluations", "Leçons des évaluations"],
            ["Review notes and action plans", "Bilans et plans d’action"],
        ),
        (
            "ID.IM-02",
            ["Lessons from exercises", "Leçons des exercices"],
            ["Review notes and action plans", "Bilans et plans d’action"],
        ),
        (
            "ID.IM-03",
            ["Operational lessons", "Retours du terrain"],
            ["Review notes and action plans", "Bilans et plans d’action"],
        ),
        (
            "ID.IM-04",
            ["Updated response plans", "Plans de réponse actualisés"],
            ["Review notes and action plans", "Bilans et plans d’action"],
        ),
        (
            "PR.AA-01",
            ["Identity lifecycle", "Cycle de vie des identités"],
            ["Access logs and permissions", "Journaux et droits d’accès"],
        ),
        (
            "PR.AA-02",
            ["Identity proofing", "Vérification des identités"],
            ["Access logs and permissions", "Journaux et droits d’accès"],
        ),
        (
            "PR.AA-03",
            [
                "User and device authentication",
                "Authentification des utilisateurs et appareils",
            ],
            ["Access logs and permissions", "Journaux et droits d’accès"],
        ),
        (
            "PR.AA-04",
            ["Secure identity assertions", "Protection des assertions d’identité"],
            ["Access logs and permissions", "Journaux et droits d’accès"],
        ),
        (
            "PR.AA-05",
            [
                "Least privilege and role separation",
                "Moindre privilège et séparation des tâches",
            ],
            ["Access logs and permissions", "Journaux et droits d’accès"],
        ),
        (
            "PR.AA-06",
            ["Physical access review", "Revue des accès physiques"],
            ["Access logs and permissions", "Journaux et droits d’accès"],
        ),
        (
            "PR.AT-01",
            ["Staff awareness", "Sensibilisation du personnel"],
            ["Training records", "Registres de formation"],
        ),
        (
            "PR.AT-02",
            ["Role-specific training", "Formation par métier"],
            ["Training records", "Registres de formation"],
        ),
        (
            "PR.DS-01",
            ["Stored data protection", "Protection des données stockées"],
            ["Protection settings and test logs", "Paramètres et résultats de tests"],
        ),
        (
            "PR.DS-02",
            ["Data in transit", "Protection des données en transit"],
            ["Protection settings and test logs", "Paramètres et résultats de tests"],
        ),
        (
            "PR.DS-10",
            ["Data in use", "Protection des données utilisées"],
            ["Protection settings and test logs", "Paramètres et résultats de tests"],
        ),
        (
            "PR.DS-11",
            ["Protected and tested backups", "Sauvegardes protégées et testées"],
            ["Protection settings and test logs", "Paramètres et résultats de tests"],
        ),
        (
            "PR.PS-01",
            ["Configuration baselines", "Configurations de référence"],
            ["Settings and change records", "Paramètres et historique des changements"],
        ),
        (
            "PR.PS-02",
            ["Software maintenance", "Maintenance logicielle"],
            ["Settings and change records", "Paramètres et historique des changements"],
        ),
        (
            "PR.PS-03",
            ["Hardware maintenance", "Maintenance matérielle"],
            ["Settings and change records", "Paramètres et historique des changements"],
        ),
        (
            "PR.PS-04",
            ["Log generation and access", "Production et accès aux journaux"],
            ["Settings and change records", "Paramètres et historique des changements"],
        ),
        (
            "PR.PS-05",
            [
                "Unauthorized software restrictions",
                "Blocage des logiciels non autorisés",
            ],
            ["Settings and change records", "Paramètres et historique des changements"],
        ),
        (
            "PR.PS-06",
            ["Secure development", "Développement sécurisé"],
            ["Settings and change records", "Paramètres et historique des changements"],
        ),
        (
            "PR.IR-01",
            ["Network access restrictions", "Restrictions d’accès réseau"],
            [
                "Architecture and resilience tests",
                "Architecture et tests de résilience",
            ],
        ),
        (
            "PR.IR-02",
            ["Environmental protection", "Protection contre les risques physiques"],
            [
                "Architecture and resilience tests",
                "Architecture et tests de résilience",
            ],
        ),
        (
            "PR.IR-03",
            ["Resilience under stress", "Résilience en situation dégradée"],
            [
                "Architecture and resilience tests",
                "Architecture et tests de résilience",
            ],
        ),
        (
            "PR.IR-04",
            ["Available capacity", "Capacité disponible"],
            [
                "Architecture and resilience tests",
                "Architecture et tests de résilience",
            ],
        ),
        (
            "DE.CM-01",
            ["Network monitoring", "Surveillance réseau"],
            ["Monitoring rules and alerts", "Règles de surveillance et alertes"],
        ),
        (
            "DE.CM-02",
            ["Physical monitoring", "Surveillance physique"],
            ["Monitoring rules and alerts", "Règles de surveillance et alertes"],
        ),
        (
            "DE.CM-03",
            ["Activity monitoring", "Suivi des activités"],
            ["Monitoring rules and alerts", "Règles de surveillance et alertes"],
        ),
        (
            "DE.CM-06",
            ["Provider monitoring", "Suivi des prestataires"],
            ["Monitoring rules and alerts", "Règles de surveillance et alertes"],
        ),
        (
            "DE.CM-09",
            ["Runtime and data monitoring", "Surveillance des systèmes et données"],
            ["Monitoring rules and alerts", "Règles de surveillance et alertes"],
        ),
        (
            "DE.AE-02",
            ["Event investigation", "Analyse des événements"],
            ["Alert history and analysis", "Historique et analyse des alertes"],
        ),
        (
            "DE.AE-03",
            ["Cross-source correlation", "Corrélation des sources"],
            ["Alert history and analysis", "Historique et analyse des alertes"],
        ),
        (
            "DE.AE-04",
            ["Event scope and impact", "Portée et impact des événements"],
            ["Alert history and analysis", "Historique et analyse des alertes"],
        ),
        (
            "DE.AE-06",
            ["Alert routing", "Acheminement des alertes"],
            ["Alert history and analysis", "Historique et analyse des alertes"],
        ),
        (
            "DE.AE-07",
            ["Threat context in analysis", "Contexte des menaces dans l’analyse"],
            ["Alert history and analysis", "Historique et analyse des alertes"],
        ),
        (
            "DE.AE-08",
            ["Incident declaration criteria", "Critères de déclaration d’incident"],
            ["Alert history and analysis", "Historique et analyse des alertes"],
        ),
        (
            "RS.MA-01",
            ["Coordinated response", "Réponse coordonnée"],
            ["Incident timeline and tickets", "Chronologie et tickets d’incident"],
        ),
        (
            "RS.MA-02",
            ["Report triage and validation", "Tri et validation des signalements"],
            ["Incident timeline and tickets", "Chronologie et tickets d’incident"],
        ),
        (
            "RS.MA-03",
            ["Incident priority", "Priorité des incidents"],
            ["Incident timeline and tickets", "Chronologie et tickets d’incident"],
        ),
        (
            "RS.MA-04",
            ["Escalation procedures", "Procédures d’escalade"],
            ["Incident timeline and tickets", "Chronologie et tickets d’incident"],
        ),
        (
            "RS.MA-05",
            ["Recovery triggers", "Critères de reprise"],
            ["Incident timeline and tickets", "Chronologie et tickets d’incident"],
        ),
        (
            "RS.AN-03",
            ["Root cause analysis", "Analyse des causes"],
            [
                "Investigation file and custody log",
                "Dossier d’enquête et chaîne de conservation",
            ],
        ),
        (
            "RS.AN-06",
            ["Investigation record integrity", "Intégrité du journal d’enquête"],
            [
                "Investigation file and custody log",
                "Dossier d’enquête et chaîne de conservation",
            ],
        ),
        (
            "RS.AN-07",
            ["Preservation of incident data", "Conservation des données d’incident"],
            [
                "Investigation file and custody log",
                "Dossier d’enquête et chaîne de conservation",
            ],
        ),
        (
            "RS.AN-08",
            ["Verified incident scale", "Ampleur vérifiée de l’incident"],
            [
                "Investigation file and custody log",
                "Dossier d’enquête et chaîne de conservation",
            ],
        ),
        (
            "RS.CO-02",
            ["Stakeholder notification", "Notification des parties prenantes"],
            ["Notification records", "Registre des notifications"],
        ),
        (
            "RS.CO-03",
            ["Authorized information sharing", "Partage autorisé des informations"],
            ["Notification records", "Registre des notifications"],
        ),
        (
            "RS.MI-01",
            ["Incident containment", "Confinement de l’incident"],
            ["Response log and checks", "Journal de réponse et vérifications"],
        ),
        (
            "RS.MI-02",
            ["Removal of incident causes", "Élimination des causes"],
            ["Response log and checks", "Journal de réponse et vérifications"],
        ),
        (
            "RC.RP-01",
            ["Recovery plan activation", "Activation du plan de reprise"],
            ["Recovery logs and sign-off", "Journal de reprise et validation"],
        ),
        (
            "RC.RP-02",
            ["Recovery action priorities", "Priorités de reprise"],
            ["Recovery logs and sign-off", "Journal de reprise et validation"],
        ),
        (
            "RC.RP-03",
            ["Pre-restore integrity checks", "Contrôles avant restauration"],
            ["Recovery logs and sign-off", "Journal de reprise et validation"],
        ),
        (
            "RC.RP-04",
            [
                "Critical operations after disruption",
                "Activités essentielles après perturbation",
            ],
            ["Recovery logs and sign-off", "Journal de reprise et validation"],
        ),
        (
            "RC.RP-05",
            ["Restored service verification", "Vérification des services rétablis"],
            ["Recovery logs and sign-off", "Journal de reprise et validation"],
        ),
        (
            "RC.RP-06",
            ["Recovery closure criteria", "Critères de clôture de la reprise"],
            ["Recovery logs and sign-off", "Journal de reprise et validation"],
        ),
        (
            "RC.CO-03",
            ["Recovery progress updates", "Suivi communiqué de la reprise"],
            ["Dated communications", "Communications datées"],
        ),
        (
            "RC.CO-04",
            ["Approved public updates", "Communications publiques approuvées"],
            ["Dated communications", "Communications datées"],
        ),
    ]
}
