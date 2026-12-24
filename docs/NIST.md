# NIST CSF 2.0

[NIST CSWP 29](https://doi.org/10.6028/NIST.CSWP.29), February 26, 2024. Appendix A, CSF Core.
Local file `docs/sources/nist/NIST.CSWP.29.pdf`, SHA-256 `3c31f46fee98cac0c4323453e5109291a213b4de7fef8c058af9bf67f717433c`.
The SHA-256 matched the PDF retrieved via the official DOI on December 24, 2026. NIST does not endorse these assessment prompts or translations.

## Review an outcome

Choose a function or search by identifier, topic, scope or owner. Open an outcome, enter the scope and describe the current state. Attach existing records only after checking their date, relevance and integrity. A link never sets a result.

Set the target with the audit owner. Mark a gap or alignment after comparing both states. Add a priority, action, owner and date when agreed. Out-of-scope outcomes need a reason. Reviewed counts include those exclusions. They measure work completed and say nothing about compliance.

Profiles are stored per outcome in the current audit. History records changes. Revisit links when source records change. A file hash cannot verify a human judgment.

[English example](images/gui-nist-en.png) · [Exemple en français](images/gui-nist-fr.png) · [Mobile](images/gui-nist-mobile-fr.png)

## Approved evidence references

These seven references bring the total to 98. Approval covers evidence references only. Direct means evidence of a specific fact only. Supporting adds context. Conditional requires an additional check. No link establishes compliance.

Source | Appendix A | Type | Reason | Limit
---|---|---|---|---
Windows JSON (native)|PR.PS-01|supporting|Windows settings sample a baseline|One host only
HardeningKitty Audit CSV|PR.PS-01|conditional|HardeningKitty checks compare settings|Verify target and baseline
Local interfaces or authorized Nmap XML|ID.AM-03|conditional|Observed interfaces or services help trace flows|Attach separate evidence of authorized network communications and data flows. The auditor must verify its content.
Asset observation|ID.AM-01|direct|Inventory identifies recorded devices|Observed devices only. Inventory completeness is unverified.
ancs:5.18|PR.AA-05|supporting|ANCS v3.1 access rights review|Check scope and separation of duties
iso:5.18|PR.AA-05|supporting|ISO/IEC 27002:2022 access rights review|Confirm least privilege in practice
Risk entry with both ratings and rationale|ID.RA-04|direct|Recorded likelihood and impact|Check assumptions and validation. A record or score alone is insufficient.
