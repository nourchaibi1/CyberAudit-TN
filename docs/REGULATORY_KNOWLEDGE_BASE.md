# ANCS knowledge base and owner review

The packaged JSON catalog covers the ANCS reference v3.1 only. Its identifiers come from the column labelled “Réf ISO 27002” in that document. No independent ISO or legal mappings are included.

For unified sessions, see [framework extensions and the draft review queue](FRAMEWORKS.md). These reuse the owner decision schema while keeping the native catalog and ledger separate from proposals.

## Private workspace

Git ignores the entire `docs/sources/` tree, including hidden files and extracted text. Keep it in a private workspace. Never force-add its contents or upload them as CI artifacts. Git ignore rules do not encrypt files or prevent access by other users.

| Local directory | Purpose |
| --- | --- |
| `docs/sources/ancs/` | Official agency publications |
| `docs/sources/iso/` | Licensed standards |
| `docs/sources/legal/` | Official Tunisian legal documents |
| `docs/sources/review/` | Private source index, review notes and owner decisions |

Empty directories do not travel with Git. From the project root, recreate them after cloning with this command.

```powershell
New-Item -ItemType Directory -Force -Path docs/sources/ancs,docs/sources/iso,docs/sources/legal,docs/sources/review
```

## Current JSON records

`src/cyberaudit/ancs.json` contains source metadata, the PDF digest, nine control subjects with printed page ranges and eleven links with rationale and limitations. Pydantic rejects embedded approvals. Page ranges include continuation rows on shared pages.

The owner keeps `docs/sources/review/decisions.json` private. Its `implementation_approved` array records permission to implement mapping IDs. Its `verification` object starts empty. Only the owner should edit it. Use a protected local folder. The program trusts file permissions and cannot authenticate who edited the file.

1. Run `cyberaudit compliance map --input audit.json --sources docs/sources --output mapping.json` from the project root. Use a fresh output filename each time.
2. Compare the reference and mapping with `ancs/ANCS_Referentiel_Audit_v3.1.pdf` under the supplied source folder. The exported `catalog` is the original draft data. The separate `verification` object holds current states and revision digests.
3. For each owner decision, key the private verification object by control reference or mapping ID. Each entry needs `decision` (approve or revoke), `revision` from that entry in the export, `decided_at` as a timestamp with time zone, and a nonempty `note`. Keep notes private. Each key stores the latest decision only.
4. Run the command again. Without the original matching PDF and both approvals the mapping stays draft. A change to the Windows definitions file invalidates all link approvals conservatively.

## Future multi-source schema

Use stable internal IDs. Reject duplicate IDs, unknown fields and missing links. Keep the source index and decisions private. Only publish controls and mappings after checking the content for licensing and privacy issues.

| Record | Fields | Rules |
| --- | --- | --- |
| Source | `source_id`, `kind`, `issuer`, `title`, `edition`, `relative_path`, `sha256`, optional `official_url` | Resolve files inside the three source directories only. Reject paths or links that escape them. Record the SHA-256 of the original bytes. URLs are metadata only. |
| Control | `control_id`, `framework`, `version`, `source_id`, `reference`, `locator`, `summary`, `applicability`, `manual_review`, `verified` | One source requirement per record. Use an original summary and a precise location. Default to `verified: false`. |
| Mapping | `mapping_id`, `control_id`, `check_id`, `rationale`, `evidence_scope`, `limitations`, `manual_review`, `verified` | One distinct control and check pair per mapping. Explain what the observation supports, what it cannot establish and what the auditor must confirm. Default to `verified: false`. |
| Owner decision | `record_type`, `record_id`, `revision_sha256`, `source_sha256`, `decision`, `decided_at_utc`, `review_note` | Owner-only approval or revocation for a specific revision. A decision on a control does not approve any mapping. |

For ISO/IEC 27001:2022, record only the control identifier and a short original paraphrase for the requirement. Never copy standard text into the knowledge base, tests or reports.

For Tunisian legislation, also require `instrument_type`, `instrument_number`, `instrument_date` and the exact official `title` on the source. Require `article` and any relevant paragraph on the control locator. Check each value against the official legal document. Do not infer dates or references from filenames or secondary summaries.

## Review and reporting rules

1. Use only authoritative documents supplied by the owner under `docs/sources/`. Wait for the relevant document before entering any reference. Do not fill gaps from memory.
2. Treat absent verification flags as false. Every new control and mapping starts as a draft. A true flag alone cannot establish approval.
3. Only the project owner can approve a control after reading its source or a mapping after reviewing both its source and rationale. Bind decisions to the source digest and the record content excluding the verification flag. Include the linked control revision and check definition in the mapping revision.
4. A verified mapping requires a verified control, a matching source file and current owner approval for both records. Missing files, changed content, missing decisions or revoked approval return affected records to draft. A public checkout without private records cannot establish verification.
5. Display separate counts for controls and mappings. Count each ID once, including when several checks support one control. Exclude drafts from any verified metrics. Never calculate regulatory compliance from a technical pass rate.

### Initial inventory

| Record type | Verified | Draft |
| --- | ---: | ---: |
| Controls | 0 | 9 |
| Mappings | 0 | 11 |

Verification describes the source or mapping review. A technical PASS describes a single observation. The auditor still needs to assess applicability, review other evidence and reach a separate conclusion about the requirement.
