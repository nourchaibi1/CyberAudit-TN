# Regulatory mapping review

A verified link identifies relevant evidence. Each control conclusion remains `MANUAL_REVIEW`, including after a technical pass. [Risk scoring](RISK_ASSESSMENT.md) is independent.

| Catalog | Mappings | Controls | Availability |
|---|---:|---:|---|
| ANCS v3.1 | 16 | 10 | 11 [native links](REGULATORY_KNOWLEDGE_BASE.md) and 5 user checks |
| ISO/IEC 27001:2022 | 15 | 8 | Matching licensed French PDF required |

Counts describe the built-in catalog. A session may contain fewer links. One finding can support several review questions.

## ANCS user checks

Match HardeningKitty 0.9.4 and `finding_list_0x6d69636b_user.csv` by provider, version, baseline digest, exact ID and expected value 1.

Baseline SHA-256 `c8cf8a5a7b46e4f94d7b57601732a2359651c878e93ad95b3cf8684d0887a2d5`

| Mapping | Assessment | ANCS / printed page | Rationale and applicability | Limitations |
|---|---|---|---|---|
| HK01 | 4407 | 8.7 / 69 | The Excel 16 user policy can constrain macros from internet-origin files, a potential code execution route. | One setting cannot show effective enforcement or user awareness. |
| HK02 | 4411 | 8.7 / 69 | The equivalent PowerPoint policy addresses execution via downloaded presentations in that profile. | No evidence for other applications or malware detection coverage. |
| HK03 | 4415 | 8.7 / 69 | The Word policy addresses execution via downloaded documents for managed Word 16 users. | Other delivery routes, exceptions and effective enforcement require review. |
| HK04 | 4407 | 8.9 / 74 | The Excel policy can be compared to an approved workstation configuration for covered users. | One snapshot cannot establish baseline approval, change history or monitoring. |
| HK05 | 4300 | 8.15 / 79 | The Windows PowerShell script block logging policy helps assess one event source where logging is authorized. | It cannot prove events reached storage, were protected, retained or analyzed. |

Office links use the user’s Office 16 policy `blockcontentexecutionfrominternet`. The logging link uses `EnableScriptBlockLogging`. A default, conflict or missing result still needs investigation.

## ISO/IEC 27001:2022 Annex A

The following questions are original review prompts. See [source editions and printed pages](SOURCES.md) for the reference copy and private catalog configuration.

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

ISO001–ISO010 use separate revisions for Windows 1.0.0 and legacy collector versions 0.6.0, 0.7.0, 0.8.0.dev0 and 0.8.0. ISO011–ISO015 follow the same scope as HK01–HK05.

## Owner decisions

```powershell
cyberaudit unified frameworks
cyberaudit unified frameworks --sources docs/sources --revisions
```

- Keep native reviews in `review/decisions.json` and extensions in `review/extensions.json` under the private source folder.
- Record the control or mapping key, `decision` (`approve` or `revoke`), exact `revision`, a private `note` and a timezone-aware `decided_at`.
- For Windows 1.0.0, use the desktop revision displayed in the GUI, such as `ISO001@1.0.0`. Never copy an older approval to a changed definition.
- Verification requires the matching source, current parent approval and current mapping approval. Notes cannot approve a link.
- Rebuild reports after review changes. Manifests cover session files and reports. Source PDFs and private review ledgers stay separate.
