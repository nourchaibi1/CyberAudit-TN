# Framework review · v0.8.0

Technical status, mapping approval and control evaluation are separate. A verified link says that evidence is relevant to a control. The control conclusion remains MANUAL_REVIEW even for a technical pass. No compliance ratios, certifications or risk scores are calculated.

## ANCS v3.1 extensions

The [native knowledge base](REGULATORY_KNOWLEDGE_BASE.md) and its private decisions remain unchanged. The local PDF matched the packaged fingerprint. Printed pages 69, 74 and 79 were reviewed alongside the underlying registry items of the user list. The owner approved reference 8.15 and the five links below for supporting technical evidence only. See the [source register](SOURCES.md).

All candidates are supporting evidence from HardeningKitty 0.9.4, scip ag user list `finding_list_0x6d69636b_user.csv`, SHA-256 `c8cf8a5a7b46e4f94d7b57601732a2359651c878e93ad95b3cf8684d0887a2d5`. Matching requires the attested version and baseline, provider, exact ID and expected value 1. No keyword matching is used. A mapping can identify a question with missing evidence. It cannot convert a default, absence or conflict into an observation.

| Mapping | Assessment | ANCS / printed page | Rationale and applicability | Limitations |
|---|---|---|---|---|
| HK01 | 4407 | 8.7 / 69 | The Excel 16 user policy can constrain macros from internet-origin files, a potential code execution route. | One setting cannot show effective enforcement or user awareness. |
| HK02 | 4411 | 8.7 / 69 | The equivalent PowerPoint policy addresses execution via downloaded presentations in that profile. | No evidence for other applications or malware detection coverage. |
| HK03 | 4415 | 8.7 / 69 | The Word policy addresses execution via downloaded documents for managed Word 16 users. | Other delivery routes, exceptions and effective enforcement require review. |
| HK04 | 4407 | 8.9 / 74 | The Excel policy can be compared to an approved workstation configuration for covered users. | One snapshot cannot establish baseline approval, change history or monitoring. |
| HK05 | 4300 | 8.15 / 79 | The Windows PowerShell script block logging policy helps assess one event source where logging is authorized. | It cannot prove events reached storage, were protected, retained or analyzed. |

The first three checks target the application-specific HKCU Office 16 Security policy value blockcontentexecutionfrominternet. The last targets EnableScriptBlockLogging for Windows PowerShell. Other user-list IDs were left unmapped. Asset applicability, organizational processes, actual effectiveness and unresolved observations need human review.

## ISO/IEC 27001:2022 Annex A

The French 2022 edition was reviewed independently. Annex A begins on printed page 12. Printed pages 17, 18 and 19 correspond to PDF pages 23, 24 and 25. The questions below are original reviewer prompts. The owner approved these 15 links and eight references for supporting technical evidence only.

| Mapping | Assessment | ISO control / printed page | Review question | Rationale | Limitations |
|---|---|---|---|---|---|
| ISO001 | win-defender | A.8.7 / 17 | How are users and devices protected from malicious code? | Check Defender protection on the endpoint. | Detection quality and staff awareness need separate evidence. |
| ISO002 | win-firewall | A.8.20 / 19 | How is network traffic controlled? | Firewall profiles indicate host filtering posture. | Review actual rules and upstream filtering separately. |
| ISO003 | win-smb1 | A.8.9 / 18 | How are secure settings defined and kept current? | Compare legacy SMB availability with the approved build. | Exceptions and configuration history are unknown. |
| ISO004 | win-rdp | A.8.9 / 18 | How are secure settings defined and kept current? | Compare remote desktop settings with the device baseline. | Approval and network reachability remain unknown. |
| ISO005 | win-uac | A.8.2 / 17 | Who can exercise elevated privileges? | UAC settings inform review of local elevation. | Check actual prompts and authorized use. |
| ISO006 | win-local-admins | A.8.2 / 17 | Who can exercise elevated privileges? | Use membership counts and account categories to inform a privileged access review. | Names are absent. Obtain an authorized roster to assess individual roles and nested groups. |
| ISO007 | win-password-policy | A.8.5 / 17 | How does sign-in enforce access policy? | Compare local password rules with sign-in requirements. | Domain overrides and other factors are outside this check. |
| ISO008 | win-lockout-policy | A.8.5 / 17 | How does sign-in enforce access policy? | Lockout settings indicate limits on repeated sign-in failures. | Effective domain rules and recovery procedures need review. |
| ISO009 | win-bitlocker | A.8.24 / 19 | How are encryption and key handling governed? | Review BitLocker protection for assessed volumes. | Key custody and recovery are untested. |
| ISO010 | win-updates | A.8.8 / 17 | How are exposures identified and corrected? | Update settings indicate one route for applying fixes. | Review exposure, installed fixes and remediation times. |
| ISO011 | 4407 | A.8.7 / 17 | How are users and devices protected from malicious code? | The Excel policy limits execution of macros from internet-origin files, one route for untrusted code. | One policy setting cannot establish effective enforcement, user awareness or malware coverage. |
| ISO012 | 4411 | A.8.7 / 17 | How are users and devices protected from malicious code? | The PowerPoint policy limits execution of macros from internet-origin files, one route for untrusted code. | One policy setting cannot establish effective enforcement, user awareness or malware coverage. |
| ISO013 | 4415 | A.8.7 / 17 | How are users and devices protected from malicious code? | The Word policy limits execution of macros from internet-origin files, one route for untrusted code. | One policy setting cannot establish effective enforcement, user awareness or malware coverage. |
| ISO014 | 4407 | A.8.9 / 18 | How are secure settings defined and kept current? | Compare the Excel internet macro policy to the approved workstation configuration. | One setting cannot establish a configuration inventory, change history or periodic review. |
| ISO015 | 4300 | A.8.15 / 18 | Can investigators rely on recorded events? | The script block logging setting is evidence about the configuration of one event source. | Does not demonstrate actual event delivery, retention, protection or analysis. |

ISO001 through ISO010 apply to native Windows provider versions 0.6.0, 0.7.0, 0.8.0.dev0 and 0.8.0. ISO011 through ISO015 use the same version, user baseline, target and application scope as HK01 through HK05 respectively. The Excel assessment supports two distinct review questions. A default value, missing observation or conflicting result still needs investigation.

Use the private source path `docs/sources/iso/ISO27001-2022.pdf` and pass `--sources docs/sources`. The built-in ISO mappings require the SHA-256 of the reviewed French PDF. A different or absent file disables them. A private `iso/catalog.json`, if present, replaces the built-in ISO catalog and must match its own PDF fingerprint. A fingerprint alone cannot establish provenance or licensing. Keep both files and all decisions outside Git.

## Decisions and outputs

```powershell
cyberaudit unified frameworks
cyberaudit unified frameworks --sources docs/sources --revisions
```

Without private sources, the 16 ANCS links appear as drafts. With the reviewed sources and private owner decisions, ANCS has 16 verified links across 10 controls and ISO has 15 verified links across eight controls. Report counters reflect distinct mapping IDs applicable to the current rows, so smaller sessions can differ. One observation may have several links and several observations may support the same reference. Standalone native and CSV commands retain their previous behavior.

The shared verification function uses the existing Ledger and Decision schema. Keep the old `review/decisions.json` for the native catalog. Only after source review and explicit owner approval may the owner record extension decisions in private `review/extensions.json`, keyed by control reference or mapping ID under verification. Record decision (approve or revoke), exact revision shown by the CLI, nonempty note and timezone-aware decided_at. The extension ledger is read only. An absent, stale or revoked approval keeps the item in draft. Mapping verification also requires the approved parent revision and matching source. Approval is never taken from a CSV, manifest, test fixture or embedded catalog flag.

The local owner controls access to these files. Manifests cover session inputs, dataset and reports. Regulatory source PDFs and private decision notes are never included. Mapping revisions in session.json identify the definitions used. Rebuild after decisions change. The HTML and PDF reference links navigate within the report offline. New review notes are bilingual. Legacy and private notes retain their original language. Strict redaction masks ISO notes in both languages. The framework and verification filters narrow the visible rows, links and reference cards. Counts and downloadable PDFs always describe the entire session.
