# CyberAudit-TN v1.1.0 · Assessment references

Both primary frameworks contain 93 reviewed control references. Each row below cites the start of the control in each PDF, counting the first PDF page as 1. The ANCS reference is its ISO 27002 column. The ISO references come from the 2022 French edition, clauses 5–8. Annex cross-references and previous editions are excluded. All review prompts are original.

| Document | SHA-256 of reviewed local copy |
|---|---|
| ANCS v3.1 | `78eec45e9a732850ffb5ea9460af9269b32c7d7d2c7cd4252f7e5e0e3c7d816a` |
| ISO/IEC 27002:2022 | `d72f990d86cfef2aa9be64b6514812a73cc08a1da6e0a20eaaa48b77867a0539` |

## Using Audit Assessment

1. Open **Audit Assessment** and choose a framework. Search by control, topic, question, evidence or check ID. Progress covers all 93 controls in that framework.
2. Choose **Review**. Record notes, recommendations and a justification. Link an existing risk to share it across reviews.
3. Select evidence or attach a PDF up to 12 MB, or a TXT, CSV or JSON file up to 2 MB. Save before adding another file.
4. Save a draft or select **Finalize** with a decision, justification and intact evidence. Justify exclusions even in drafts. Check relevance and corroboration manually.

Select ANCS and ISO 27002 in Reports to export decisions and evidence identifiers. Keep local backups private because they include attachments.

## Utiliser le questionnaire d’audit

Ouvrez un audit, puis **Questionnaire d’audit**. Choisissez le référentiel et filtrez par catégorie, état ou texte. Chaque référentiel conserve ses propres décisions pour les 93 contrôles. La progression concerne toujours le référentiel entier.

Choisissez **Examiner** pour consulter les observations, saisir vos notes et proposer des corrections. Sélectionnez une preuve existante ou joignez un PDF (12 Mo maximum), un fichier TXT, CSV ou JSON (2 Mo maximum). Pour ajouter un autre document, enregistrez puis rouvrez le contrôle. Les deux référentiels peuvent partager le même risque du registre.

Enregistrez sans cocher **Finaliser** pour conserver un brouillon. Justifiez toute exclusion. Une décision finale exige une justification et une preuve intacte. Vérifiez la pertinence des pièces et les conditions de corroboration. Sélectionnez ANCS et ISO 27002 dans les rapports pour exporter les décisions. Protégez les sauvegardes qui contiennent les pièces jointes.

## Interpretation

Each framework has four conditional supporting links. Without additional evidence, 18/93 controls (19.35%) have an unconditional link. Controls 5.12 and 8.22 require corroboration. Control 8.8 retains a separate Windows configuration link. Including conditional links gives 20/93 (21.51%).

The 38 source and control pairs cover 20 of 93 controls in each framework. Each pair is evaluated separately for each framework. Sixteen ANCS links retain the IDs and approval states shown in the existing review screen. The 22 additional ANCS links and all 38 ISO 27002 links are approved technical evidence references only. No approval transfers between frameworks. The other 73 controls in each framework require manual evidence. Coverage counts controls once even when multiple sources apply. A failed observation can count as available evidence.

Direct evidence addresses a specific fact. Supporting evidence provides context. Unavailable means there is no mapped technical source. For each manual-only row request the relevant records, interview the responsible person and sample actual practice against the cited pages. No collector verifies those procedures. Every conclusion requires manual review.

Windows checks use the existing native selectors. HardeningKitty IDs require eligible imported observations under the existing baseline and target rules. Local snapshots and Nmap XML require intact stored files. Asset owner and criticality are manual annotations on observed assets. A recorded source indicates a candidate for inspection, without certifying completeness or individual field quality.

## 5 · Organizational security

| Ref | ANCS p. | ISO 27002 PDF p. | Review prompt | Evidence | Source | Existing ANCS ID | Rationale | Limitation or follow-up |
|---|---:|---:|---|---|---|---|---|---|
| 5.1 | 6 | 22 | Review policy ownership | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.2 | 6 | 24 | Assign security duties | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.3 | 7 | 25 | Separate conflicting duties | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.4 | 7 | 26 | Check management oversight | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.5 | 7 | 27 | Maintain authority contacts | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.6 | 8 | 28 | Participate in specialist groups | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.7 | 8 | 29 | Act on threat reports | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.8 | 9 | 30 | Review project safeguards | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.9 | 9 | 32 | Reconcile assets and owners | direct | local | — | Host and interface identifiers document one asset | Verify identity and reconcile duplicates |
| 5.9 | 9 | 32 | Reconcile assets and owners | direct | nmap | — | Imported host records provide observed inventory entries | Check scan scope and freshness |
| 5.9 | 9 | 32 | Reconcile assets and owners | supporting | owner | — | An owner field records responsibility claimed for one asset | Confirm acceptance and currency with the named owner |
| 5.10 | 10 | 34 | Define permitted asset use | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.11 | 10 | 35 | Recover issued assets | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.12 | 11 | 36 | Set sensitivity levels | supporting (conditional) | criticality | — | Asset priority helps identify classification candidates | Require a classification record for information held by this asset. Classify the data separately |
| 5.13 | 11 | 37 | Apply sensitivity labels | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.14 | 12 | 39 | Protect exchanges | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.15 | 14 | 41 | Set access rules | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.16 | 15 | 43 | Track identity lifecycles | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.17 | 16 | 45 | Protect credentials | direct | win-password-policy | M05 | Local policy exposes password constraints | Review credential issuance and resets |
| 5.18 | 19 | 47 | Reassess granted rights | supporting | win-local-admins | M08 | Local grants provide review candidates | Obtain approval history |
| 5.19 | 20 | 48 | Evaluate supplier exposure | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.20 | 22 | 51 | Specify contractual safeguards | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.21 | 23 | 53 | Trace ICT supply dependencies | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.22 | 24 | 55 | Review supplier changes | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.23 | 25 | 56 | Govern cloud adoption and exit | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.24 | 26 | 59 | Prepare incident playbooks | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.25 | 26 | 61 | Triage security events | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.26 | 27 | 61 | Coordinate incident response | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.27 | 28 | 62 | Apply incident lessons | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.28 | 28 | 63 | Preserve evidence provenance | supporting | local | — | A stored snapshot has a traceable file reference | Review custody and admissibility separately |
| 5.29 | 29 | 64 | Maintain safeguards during disruption | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.30 | 31 | 65 | Test ICT recovery readiness | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.31 | 32 | 66 | Track binding obligations | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.32 | 33 | 68 | Respect intellectual rights | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.33 | 34 | 69 | Safeguard retained records | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.34 | 35 | 71 | Review personal data safeguards | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.35 | 36 | 72 | Arrange independent scrutiny | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 5.36 | 36 | 73 | Check adherence to internal rules | supporting | win-firewall | — | Profile settings can be sampled against internal rules | Requires documented policy and exceptions |
| 5.37 | 37 | 74 | Maintain operating instructions | unavailable | Manual | — | No mapped observation | Verify records and practice |

## 6 · People security

| Ref | ANCS p. | ISO 27002 PDF p. | Review prompt | Evidence | Source | Existing ANCS ID | Rationale | Limitation or follow-up |
|---|---:|---:|---|---|---|---|---|---|
| 6.1 | 37 | 75 | Check candidate vetting | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 6.2 | 38 | 76 | Define employment obligations | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 6.3 | 38 | 78 | Evaluate staff training | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 6.4 | 39 | 79 | Review disciplinary procedures | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 6.5 | 40 | 80 | Track duties after role changes | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 6.6 | 41 | 81 | Review secrecy commitments | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 6.7 | 42 | 82 | Protect remote work | supporting | win-rdp | — | Remote desktop configuration informs remote work review | Check approved channels and staff practices |
| 6.8 | 43 | 84 | Enable staff reporting | unavailable | Manual | — | No mapped observation | Verify records and practice |

## 7 · Physical security

| Ref | ANCS p. | ISO 27002 PDF p. | Review prompt | Evidence | Source | Existing ANCS ID | Rationale | Limitation or follow-up |
|---|---:|---:|---|---|---|---|---|---|
| 7.1 | 43 | 85 | Inspect site boundaries | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.2 | 44 | 86 | Control site entry | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.3 | 47 | 88 | Secure work areas | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.4 | 47 | 89 | Observe physical access | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.5 | 48 | 90 | Mitigate environmental hazards | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.6 | 50 | 91 | Set restricted area practices | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.7 | 51 | 92 | Prevent unattended exposure | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.8 | 52 | 93 | Check equipment placement | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.9 | 53 | 94 | Protect assets away from site | supporting | win-bitlocker | — | Encryption can reduce exposure away from site | Verify actual off-site use and custody |
| 7.10 | 55 | 95 | Track storage media | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.11 | 57 | 97 | Check utility resilience | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.12 | 58 | 98 | Protect cable routes | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.13 | 59 | 99 | Oversee equipment servicing | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 7.14 | 60 | 100 | Verify sanitization before reuse | unavailable | Manual | — | No mapped observation | Verify records and practice |

## 8 · Technological security

| Ref | ANCS p. | ISO 27002 PDF p. | Review prompt | Evidence | Source | Existing ANCS ID | Rationale | Limitation or follow-up |
|---|---:|---:|---|---|---|---|---|---|
| 8.1 | 61 | 101 | Review endpoint safeguards | supporting | win-defender | — | Endpoint protection state helps sample device hardening | Verify fleet scope and device management |
| 8.1 | 61 | 101 | Review endpoint safeguards | supporting | win-bitlocker | — | Disk encryption limits exposure of lost devices | Check protected volumes and recovery |
| 8.2 | 63 | 103 | Limit elevated privileges | supporting | win-local-admins | M07 | ISO 27002 only — Administrator counts by account category and source support privilege review. Names are not collected. | Verify business need and duration |
| 8.2 | 63 | 103 | Limit elevated privileges | supporting | win-uac | — | Elevation prompts constrain privileged operations | Check exceptions and administrator grants |
| 8.3 | 64 | 105 | Enforce data restrictions | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.4 | 66 | 107 | Restrict source repositories | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.5 | 67 | 108 | Test login protections | direct | win-lockout-policy | M06 | Lockout settings describe retry limits | Check remote and federated access |
| 8.5 | 67 | 108 | Test login protections | supporting | win-password-policy | — | Password rules affect one login factor | Verify MFA and actual login paths |
| 8.6 | 68 | 109 | Plan resource capacity | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.7 | 69 | 111 | Check malware defenses | direct | win-defender | M01 | Real-time status measures one endpoint defense | Check exclusions and other engines |
| 8.7 | 69 | 111 | Check malware defenses | supporting | HardeningKitty 4407 | HK01 | Excel macro policy addresses one execution path | Check effective user scope |
| 8.7 | 69 | 111 | Check malware defenses | supporting | HardeningKitty 4411 | HK02 | PowerPoint macro policy addresses one execution path | Check trusted locations |
| 8.7 | 69 | 111 | Check malware defenses | supporting | HardeningKitty 4415 | HK03 | Word macro policy addresses one execution path | Check overrides and signed content |
| 8.8 | 72 | 113 | Track vulnerability remediation | supporting | win-updates | M10 | ISO 27002 only — Windows Update policy and service settings describe configuration. They do not establish patch history. | Determine missing fixes independently |
| 8.8 | 72 | 113 | Track vulnerability remediation | supporting (conditional) | nmap | — | Host list helps reconcile remediation scope | Require a vulnerability management or remediation record tied to the observed host. No vulnerability or patch determination |
| 8.9 | 74 | 116 | Compare settings to baselines | supporting | win-uac | M04 | Elevation settings give a baseline sample | Compare with approved exceptions |
| 8.9 | 74 | 116 | Compare settings to baselines | supporting | win-rdp | M11 | Remote desktop state is a configuration sample | Check approved remote access policy |
| 8.9 | 74 | 116 | Compare settings to baselines | supporting | HardeningKitty 4407 | HK04 | Excel policy provides a baseline sample | Confirm approved profile |
| 8.9 | 74 | 116 | Compare settings to baselines | supporting | win-smb1 | — | Protocol state can be compared with a build profile | Obtain authorized baseline |
| 8.9 | 74 | 116 | Compare settings to baselines | supporting | HardeningKitty 4411 | — | PowerPoint policy can reveal configuration drift | Check approved Office profile |
| 8.9 | 74 | 116 | Compare settings to baselines | supporting | HardeningKitty 4415 | — | Word policy can reveal configuration drift | Check approved Office profile |
| 8.9 | 74 | 116 | Compare settings to baselines | supporting | HardeningKitty 4300 | — | Logging configuration provides a baseline checkpoint | Confirm policy scope and defaults |
| 8.10 | 74 | 118 | Verify data removal | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.11 | 75 | 120 | Obscure sensitive fields | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.12 | 75 | 122 | Control data leakage | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.13 | 76 | 123 | Test backup recovery | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.14 | 78 | 125 | Check failover capacity | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.15 | 79 | 126 | Review log production and protection | supporting | HardeningKitty 4300 | HK05 | Script logging setting identifies a potential event source | Verify delivery and retention |
| 8.16 | 81 | 129 | Evaluate anomaly detection | supporting | HardeningKitty 4300 | — | Script events can feed monitoring | Check collection and alert handling |
| 8.17 | 83 | 131 | Align system clocks | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.18 | 83 | 132 | Restrict powerful utilities | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.19 | 84 | 133 | Govern software installation | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.20 | 86 | 134 | Review network defenses | direct | win-firewall | M02 | Profile state shows local filtering activation | Inspect rules and upstream enforcement |
| 8.20 | 86 | 134 | Review network defenses | direct | win-smb1 | M03 | Feature state indicates legacy protocol availability | Check negotiated traffic separately |
| 8.20 | 86 | 134 | Review network defenses | supporting | local | — | Addresses and gateways describe local connectivity | Do not infer effective filtering |
| 8.21 | 87 | 135 | Check network service safeguards | supporting | local | — | DNS and gateway settings identify service dependencies | Check service agreements and safeguards |
| 8.22 | 88 | 137 | Validate network boundaries | supporting (conditional) | local | — | Compare interface prefixes with documented zones | Require separate segmentation evidence such as enforced inter-zone rules or isolation test results. IP addresses cannot establish isolation. Verify routing and isolation rules |
| 8.22 | 88 | 137 | Validate network boundaries | supporting (conditional) | nmap | — | Imported addresses give a sample for zone reconciliation | Require separate segmentation evidence such as enforced inter-zone rules or isolation test results. IP addresses cannot establish isolation. Visibility alone cannot establish isolation |
| 8.23 | 88 | 138 | Restrict unsafe browsing | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.24 | 89 | 139 | Review encryption and keys | supporting | win-bitlocker | M09 | Volume state indicates disk protection | Check key custody and recovery |
| 8.25 | 91 | 141 | Integrate security into development | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.26 | 92 | 142 | Define application safeguards | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.27 | 95 | 144 | Review architecture decisions | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.28 | 95 | 146 | Check coding practices | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.29 | 97 | 149 | Test security before release | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.30 | 98 | 150 | Oversee external development | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.31 | 99 | 151 | Isolate development and production | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.32 | 100 | 153 | Authorize and trace changes | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.33 | 101 | 154 | Protect test datasets | unavailable | Manual | — | No mapped observation | Verify records and practice |
| 8.34 | 102 | 155 | Limit audit disruption | unavailable | Manual | — | No mapped observation | Verify records and practice |

## Preserved optional ISO 27001 references

These 15 supporting links remain in the existing optional catalog. The page numbers are from that catalog. No additional ISO 27001 review was performed.

| ID | Source | Reference | Page |
|---|---|---|---:|
| ISO001 | win-defender | A.8.7 | 17 |
| ISO002 | win-firewall | A.8.20 | 19 |
| ISO003 | win-smb1 | A.8.9 | 18 |
| ISO004 | win-rdp | A.8.9 | 18 |
| ISO005 | win-uac | A.8.2 | 17 |
| ISO006 | win-local-admins | A.8.2 | 17 |
| ISO007 | win-password-policy | A.8.5 | 17 |
| ISO008 | win-lockout-policy | A.8.5 | 17 |
| ISO009 | win-bitlocker | A.8.24 | 19 |
| ISO010 | win-updates | A.8.8 | 18 |
| ISO011 | 4407 | A.8.7 | 17 |
| ISO012 | 4411 | A.8.7 | 17 |
| ISO013 | 4415 | A.8.7 | 17 |
| ISO014 | 4407 | A.8.9 | 18 |
| ISO015 | 4300 | A.8.15 | 18 |
