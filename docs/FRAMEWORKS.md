# Framework review · v0.7.0

Technical status, mapping approval and control evaluation are separate. A verified link says that evidence is relevant to a control. The control conclusion remains MANUAL_REVIEW even for a technical pass. No compliance ratios, certifications or risk scores are calculated.

## ANCS v3.1 owner review queue

The [native knowledge base](REGULATORY_KNOWLEDGE_BASE.md) and its private decisions remain unchanged. The local PDF matched the packaged fingerprint. Printed pages 69, 74 and 79 were reviewed alongside the underlying registry items of the user list. The local inventory still verifies nine references and eleven native links. New reference 8.15 and all five links below remain **draft**. No decision file was edited.

All candidates are supporting evidence from HardeningKitty 0.9.4, scip ag user list `finding_list_0x6d69636b_user.csv`, SHA-256 `c8cf8a5a7b46e4f94d7b57601732a2359651c878e93ad95b3cf8684d0887a2d5`. Matching requires the attested version and baseline, provider, exact ID and expected value 1. No keyword matching is used. A mapping can identify a question with missing evidence. It cannot convert a default, absence or conflict into an observation.

| Draft | Assessment | ANCS / printed page | Rationale and applicability | Limitations |
|---|---|---|---|---|
| HK01 | 4407 | 8.7 / 69 | The Excel 16 user policy can constrain macros from internet-origin files, a potential code execution route. | One setting cannot show effective enforcement or user awareness. |
| HK02 | 4411 | 8.7 / 69 | The equivalent PowerPoint policy addresses execution via downloaded presentations in that profile. | No evidence for other applications or malware detection coverage. |
| HK03 | 4415 | 8.7 / 69 | The Word policy addresses execution via downloaded documents for managed Word 16 users. | Other delivery routes, exceptions and effective enforcement require review. |
| HK04 | 4407 | 8.9 / 74 | The Excel policy can be compared to an approved workstation configuration for covered users. | One snapshot cannot establish baseline approval, change history or monitoring. |
| HK05 | 4300 | 8.15 / 79 | The Windows PowerShell script block logging policy helps assess one event source where logging is authorized. | It cannot prove events reached storage, were protected, retained or analyzed. |

The first three checks target the application-specific HKCU Office 16 Security policy value blockcontentexecutionfrominternet. The last targets EnableScriptBlockLogging for Windows PowerShell. Other user-list IDs were left unmapped. Asset applicability, organizational processes, actual effectiveness and unresolved observations need human review.

## ISO/IEC 27001:2022 Annex A

[ISO's official publication record](https://www.iso.org/standard/27001) identifies the ISMS requirements standard. [ISO/IEC 27002:2022](https://www.iso.org/standard/75652.html) is guidance. The workspace has neither an authorized Annex A edition nor independent ISO review metadata or licensed 27002 guidance. The public record and ANCS's ISO 27002 numbering cannot verify an Annex A link. There are **zero ISO links**, with independent review pending. No paid material was downloaded or copied.

The optional private input is an authorized `iso/ISO27001-2022.pdf` with an owner-authored `iso/catalog.json` under the sources root. The catalog schema is `ISOCatalog` in `src/cyberaudit/unified/frameworks.py`. It requires the edition label, the PDF SHA-256 and an entries array. Each local proposal needs an ISO-prefixed three-digit mapping ID, independent Annex A identifier, printed page, provider, control ID, provider version, applicability, relevance, short original rationale and limits. Include baseline SHA-256 for HardeningKitty only. Never put standards text or confidential notes into report metadata. No catalog is shipped.

An absent or mismatched source disables ISO links. Malformed catalogs fail validation. A digest comparison does not establish edition, licensing, citation accuracy or authenticity. Those are owner checks. Format validation cannot establish that an identifier exists. Only synthetic code paths have been tested for a second framework.

## Decisions and outputs

```powershell
cyberaudit unified frameworks
cyberaudit unified frameworks --sources docs/sources --revisions
```

Without private sources, the 16 ANCS links appear as drafts. The local source-backed inventory has 11 verified and 5 draft. Report counters reflect distinct mapping IDs applicable to the current rows, so smaller sessions can differ. One observation may have several links and several observations may support the same reference. Standalone native and CSV commands retain their previous behavior.

The shared verification function uses the existing Ledger and Decision schema. Keep the old `review/decisions.json` for the native catalog. Only after source review and explicit owner approval may the owner record extension decisions in private `review/extensions.json`, keyed by control reference or mapping ID under verification. Record decision (approve or revoke), exact revision shown by the CLI, nonempty note and timezone-aware decided_at. The extension ledger is read only. An absent, stale or revoked approval keeps the item in draft. Mapping verification also requires the approved parent revision and matching source. Approval is never taken from a CSV, manifest, test fixture or embedded catalog flag.

The local owner controls access to these files. Manifests cover session inputs, dataset and reports. Regulatory source PDFs and private decision notes are never included. Mapping revisions in session.json identify the definitions used. Rebuild after decisions change. The HTML and PDF reference links navigate within the report offline. Catalog notes remain in their source language.
