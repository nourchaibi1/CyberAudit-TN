# CyberAudit-TN v1.1.0 risk workflow

The local French edition of ISO/IEC 27005:2018 informed this workflow. **ISO/IEC 27005:2022 superseded the 2018 edition.** [ISO lists the withdrawal and replacement](https://www.iso.org/standard/75281.html). The references below describe the historical edition. They do not establish conformity.

Source file `docs/sources/iso/ISO_CEI_27005_2018.pdf` has SHA-256 `29cda8973ca394fdd553fa60d7733621919552fb00d01b1765b2dc9f5483d6dc`. The PDF page count starts at 1 and includes six preliminary pages. Each row gives the start pages of the relevant sections.

| 2018 section | Printed page | PDF page | How the auditor uses it |
|---|---:|---:|---|
| 7.1–7.2.1 | 6 | 12 | Describe the objective, affected operations and approach. |
| 7.2.2–7.2.4 | 7 | 13 | Define business impact, evaluation priorities and the conditions for acceptance. |
| 7.3, 7.4 | 8, 9 | 14, 15 | Set boundaries, accountability and decision authority. |
| 8.1, 8.2.1–8.2.2 | 9, 10 | 15, 16 | Identify information and supporting assets, their importance and dependencies. |
| 8.2.3–8.2.4 | 11 | 17 | Describe the threat and safeguards already operating. |
| 8.2.5 | 12 | 18 | Identify the weakness relevant to that threat. |
| 8.2.6 | 13 | 19 | Explain the potential effect on business operations. |
| 8.3.1–8.3.2 | 14, 15 | 20, 21 | Choose an analysis approach and justify impact for the scenario. |
| 8.3.3–8.3.4 | 16 | 22 | Assess likelihood in light of controls and record the basis for the risk level. |
| 8.4 | 17 | 23 | Compare the estimate with the documented criteria and explain priority. |
| 9.1–9.2 | 17, 19 | 23, 25 | Select a response and plan safeguards where appropriate. Estimate remaining exposure. |
| 9.3–9.5 | 20, 21, 21 | 26, 27, 27 | Consider retaining exposure, avoiding the activity or sharing responsibility. |
| 10 | 21 | 27 | Record who decided, when, and why the remaining exposure was accepted or rejected. |
| 11 | 22 | 28 | Identify contacts for review and escalation. |
| 12.1–12.2 | 23, 24 | 29, 30 | Track indicators, changing assumptions and the next review of risk and process. |

## Using the workspace

1. Edit a Windows finding or choose **New scenario**. Select an inventory asset or observation. Record the information asset, criticality, threat, weakness and consequences. An observed host alone establishes no vulnerability.
2. Use **Link existing risk** in either questionnaire to associate the same scenario with both frameworks.
3. Document the initial baseline and current safeguards. Enter a residual forecast separately. Reassessment requires a plan, verifier, date and intact evidence.
4. The matrix uses current likelihood × impact, each rated 1–5. Default ranges are low 1–4, medium 5–9, high 10–16 and critical 17–25. ISO 27005 does not mandate these project settings. Revisit decisions after changing thresholds.
5. Choose mitigation, retention, avoidance or transfer. Set an owner and date. Retention can accept current exposure. Other treatments require verified reassessment before residual acceptance. Approvals are recorded without digital signatures.
6. Record monitoring contacts and review dates. Export **Risk register** and **Remediation** to include scenarios and actions. No action runs automatically.

## Repères en français

L’édition ISO/IEC 27005:2022 remplace celle de 2018. La matrice 5×5 et les seuils relèvent du projet. Décrivez le contexte, les actifs, les menaces, les vulnérabilités et les conséquences avant de justifier les notes. Seul le score actuel alimente la matrice. Distinguez la prévision résiduelle de la réévaluation après vérification documentée. Reliez le scénario aux deux questionnaires si nécessaire. Consignez la décision, le responsable, les preuves et la prochaine revue. Aucune correction automatique n’est exécutée.
