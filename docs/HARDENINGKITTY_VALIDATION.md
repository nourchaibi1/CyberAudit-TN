# HardeningKitty field validation

**Field validation completed for one user profile.** HardeningKitty 0.9.4 produced a comma-delimited, UTF-8-compatible Audit export using the bundled `finding_list_0x6d69636b_user.csv` on non-elevated French Windows (fr-FR). All 56 IDs matched the baseline and all 560 original fields matched the imported JSON. Both report languages, embedded PDF bytes, strict masking and SHA-256 manifests were checked locally. No duplicate IDs occurred in this capture. Conflict and duplicate tests use synthetic evidence.

The collection log warned that language-dependent checks may be inaccurate on fr-FR. The warning alone does not explain missing evidence. The CSV recorded 52 Failed and 4 Passed. Comparing the DefaultValue flag, user list and report writer showed that 51 registry rows used defaults. All eleven empty Results matched empty baseline defaults and carried Failed. The other 40 matched populated defaults (38 Failed, 2 Passed). A fallback does not establish the effective value or explain why the registry read returned no value.

Adapter 1.1 reprocessed the original CSV after checking its hash. It preserved all 560 fields and produced 11 unknown, 40 manual review, 3 fail and 2 pass. Treat the last five as source-based assessments, subject to the language warning. Both English and French reports displayed the warning and the missing-value notices. All four manifests for private and masked language variants verified. Archived 1.0 reports retain their historical counts. Use the revised reports for decisions.

This validation covers import fidelity only. Machine assessments, other baselines and other locales require independent validation.

## 1. Prepare an authorized user audit

Confirm written scope for the Windows asset, user profile, baseline, collection window and evidence retention. Prefer an existing approved, single-run Audit CSV with a collection record. For an existing report, skip collection, set `$csv` to its absolute local path and use a fresh private working directory. If its scope is uncertain, keep it separate and record the gap.

For a new collection, manually obtain the reviewed source archive from [scip ag’s official repository](https://github.com/scipag/HardeningKitty) at an approved commit. Record the commit and verify the source against your organization's trusted copy. Extract the complete tree locally. Use its matching [user list](https://github.com/scipag/HardeningKitty/blob/master/lists/finding_list_0x6d69636b_user.csv). Never run a list supplied with an untrusted report.

Open a normal PowerShell session in the extracted module folder. The [official instructions](https://github.com/scipag/HardeningKitty#readme) recommend ordinary user context for user settings. This example assesses that profile only. Audit mode reads settings and writes evidence. It does not apply the baseline. The example creates a private working folder under your local profile and writes a CSV. Confirm that location is approved and access-controlled. Stop if policy blocks execution or access. Do not bypass policy, elevate or change settings.

```powershell
$ErrorActionPreference = 'Stop'
$module = (Resolve-Path -LiteralPath .\HardeningKitty.psm1).Path
$list = (Resolve-Path -LiteralPath .\lists\finding_list_0x6d69636b_user.csv).Path
$work = Join-Path $env:LOCALAPPDATA ("CyberAudit-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
$csv = Join-Path $work 'audit.csv'
Get-FileHash -LiteralPath $module,$list -Algorithm SHA256
Import-Module -Name $module -ErrorAction Stop
$start = [datetime]::UtcNow
if (Test-Path -LiteralPath $csv) { throw 'Use a fresh report path' }
HardeningKitty\Invoke-HardeningKitty -Mode Audit -FileFindingList $list -Report -ReportFile $csv
$end = [datetime]::UtcNow
$start.ToString('o')
$end.ToString('o')
$csv
```

Record the UTC times, pseudonymous asset and user identifiers, authorized session ID, module and list hashes, PowerShell version, Windows language, warnings and completion status in a protected collection record. The [upstream writer](https://github.com/scipag/HardeningKitty/blob/master/HardeningKitty.psm1#L3375-L3382) appends rows. Never reuse a filename. Quarantine partial or appended exports. A parseable file alone cannot prove completion. Do not edit, resave in Excel or upload evidence.

## 2. Verify the real import locally

Use a shell where CyberAudit-TN is already available. Work only in the restricted folder. This comparison requires an unredacted private JSON. If that is prohibited, use the redacted workflow in [INTEGRATIONS.md](INTEGRATIONS.md) and record that full source comparison was skipped.

```powershell
Set-Location -LiteralPath $work
$before = (Get-FileHash -LiteralPath $csv -Algorithm SHA256).Hash
# Append --language-warning to the next command if the collector reported one.
cyberaudit integrations import --provider hardeningkitty --input $csv --output real.json
if ($LASTEXITCODE -ne 0) { throw 'Import failed' }
$jsonHash = (Get-FileHash -LiteralPath .\real.json -Algorithm SHA256).Hash.ToLowerInvariant()
$a = Get-Content -LiteralPath .\real.json -Raw -Encoding UTF8 | ConvertFrom-Json
if ($a.simulated -or $a.provider -ne 'hardeningkitty' -or $a.source.sha256 -ne $before) {
    throw 'Unexpected provenance'
}
# Official comma export, UTF-8. For UTF-16 LE use Unicode instead.
$rows = @(Import-Csv -LiteralPath $csv -Delimiter ',' -Encoding UTF8)
if (!$rows.Count -or $rows.Count -ne $a.findings.Count) { throw 'Row count mismatch' }
for ($i = 0; $i -lt $rows.Count; $i++) {
    $f = $a.findings[$i]
    foreach ($p in $rows[$i].PSObject.Properties) {
        if ($p.Name -notin $f.original.PSObject.Properties.Name -or
            ![string]::Equals([string]$p.Value, [string]$f.original.($p.Name), [StringComparison]::Ordinal)) {
            throw "Source field mismatch at record $($i + 1)"
        }
    }
}
$counted = @($a.findings | Where-Object { !$_.duplicate_of })
$counted | Group-Object status | Select-Object Name,Count
$a.findings | Where-Object { $_.duplicate_of -or $_.review -or $_.status -in 'review','unknown' } |
    Select-Object finding_id,original_status,status,default_used,duplicate_of,review
cyberaudit integrations report --input real.json --sha256 $jsonHash --output-dir validation
if ($LASTEXITCODE -ne 0) { throw 'Rendering failed' }
cyberaudit evidence verify --manifest validation-manifest.json
if ($LASTEXITCODE -ne 0) { throw 'Output verification failed' }
if ((Get-FileHash -LiteralPath $csv).Hash -ne $before) { throw 'CSV changed' }
```

Compare the JSON digest to the one printed at import and retain it independently. For legacy Windows-1252, confirm the source code page before specifying `--encoding cp1252` and use a matching independent decoder. Never change encoding simply to suppress an error. Check accented values against the original console when available. Encoding loss during export cannot be repaired by the importer.

### Acceptance checklist

- Confirm the collector finished. Reconcile any skipped or inaccessible controls with collection warnings. A list length is not a required row count.
- Compare first, middle and last rows, every unfamiliar verdict and representative passes/failures against [upstream fields](https://github.com/scipag/HardeningKitty/blob/master/HardeningKitty.psm1#L1840-L1853). Check ID, category, TestResult, Result, Recommended, SeverityFinding and Severity. Missing observations alone must never produce a failure. Preserve explicit source verdicts separately from collection limitations.
- Check that counts by status sum to counted rows and counted rows plus duplicate links equal all parsed rows. Inspect every link against **all** original columns. Verify disagreements remain visible.
- Open `validation/audit.html` offline. Switch languages, search a known control, filter a verdict and check both PDFs against the same totals and source hash. Compare embedded downloads with the corresponding PDF hashes. Check long values, accents and page breaks.
- Repeat import with `--redact --output masked.json` and report into a separate fresh directory. Check JSON, HTML and both PDFs for known private values before sharing. Keep hashes and manifests protected. They detect changes relative to a trusted copy and cannot certify authorship.
- Record date, revisions, locale, encoding, counts, exceptions, reviewer and pass/fail per step. Report only non-sensitive summaries. Stop release validation on unexplained differences. Preserve originals and reproduce issues with minimal synthetic rows.

## 3. Duplicate and conflict review

Current behavior in `integrations/normalizer.py` is confined to one parsed CSV. Exact parsed fields include optional and unknown columns. Quoting differences alone disappear during parsing. No rows are removed.

| Input | Current handling | Review consequence |
|---|---|---|
| Identical nonblank ID and every field equal | Link later copies to the first before masking | Count once, inspect provenance for appended runs |
| Same ID, opposite verdicts or differing observations | Retain distinct rows and flag repeated ID | No winner selected. Both affect status totals |
| Same ID, different filter, baseline or metadata | Same general review flag | May be distinct controls rather than a contradiction |
| Blank ID or differing ID spelling | No exact collapse | Possible duplicates remain counted |
| Similar native name or category | Keyword suggestion only | Cannot establish equivalence |

The importer does not classify conflicts separately. A passed and failed pair can represent one unresolved control. Current totals describe observations, not unique control coverage. Unredacted report loading rebuilds normalization and duplicate relationships. Redacted JSON lacks raw fields, so link consistency can be checked but original equality cannot be independently re-established. Protect the pre-redaction decision record. A trusted digest is especially important for masked output.

## 4. Proposed optional execution architecture

Keep offline import available without any collector. Add a separate opt-in runner with four stages.

1. **Plan.** A registered adapter declares supported OS, fixed Audit-only arguments, expected artifacts, user scope, resource limits and known side effects. Verify a locally supplied module, publisher, version and signed baseline hashes. No auto-installation, tool discovery from evidence, arbitrary commands or policy changes.
2. **Authorize.** Show the exact tool, account scope, asset, session, list hash, destination and expected writes. Require explicit single-run authorization bound to that plan. Expire approval on changes. Stop on trust prompts, insufficient permissions or elevation requirements.
3. **Collect.** Recheck identity and hashes immediately before execution. Use a non-elevated process with fixed arguments, a fresh private directory, bounded output, timeout and cancellation. Record UTC times, locale, warnings, errors and exit status. Preserve incomplete artifacts separately and block automatic import after interruption or failed validation.
4. **Hand off.** Bind the CSV and log digests to a protected collection record. Pass the bounded artifact through the existing registry and propagate verified warnings. Require scope validation before including it in a bundle. Retain an independent import-only path for evidence from other approved collection processes.

Test denied consent, changed binaries or lists, cancellation, partial or appended exports, warning propagation and offline operation with no third-party tools installed before enabling execution.

## 5. Proposed unified reporting architecture

**Design only.** Keep current native, import and report commands unchanged. Add a separate, opt-in bundle validator and renderer.

1. Create a collection scope before either run with an opaque engagement ID, stable inventory-backed asset ID, shared assessment session UUID, UTC interval and user or machine scope. Record the profile ID for user findings. Avoid hostnames as identity keys.
2. Bind each original artifact digest and byte length to that scope in a protected collector record. Include actor, start/end, tool and adapter versions, baseline digest, mode, real/simulated flag, native session UUID or import UUID, original CSV digest and transformation history. Native session metadata alone lacks a stable asset binding. An import UUID identifies ingestion only.
3. Verify each digest and authenticated scope record against a trusted inventory and collection register. Require exact asset and shared session matches, compatible account scope, real/simulated parity and times inside the approved window. Reject missing, ambiguous, stale, reused or contradictory bindings. Never infer identity from filenames, timestamps, identical values or co-location. Legacy evidence without independently verifiable bindings remains separate.
4. Reference immutable observations by artifact digest, provider and record ID. Link derived redacted artifacts to parents. Use a reviewed, versioned equivalence registry requiring matching setting, effective scope, baseline semantics, expected predicate, units and observation method. Compare normalized values only where a rule exists. A single firewall profile cannot stand in for a native multi-profile assessment.
5. Show separate source counts and a reconciled control view. Count confirmed equivalent agreements once. Give contradictory comparable evidence one unresolved group with every observation visible and no automatic pass or fail. Keep incomplete and uncertain matches separate for review. Record reviewer decisions, reasons, rule versions and timestamps without overwriting originals.
6. Render bilingual HTML and PDF from one validated snapshot. Include scope, source limitations, conflicts, duplicate links and provenance. Apply redaction to every output including embedded PDFs. Hash the bundle and derivatives. Preserve existing native ANCS evaluation and all nine references and eleven mappings. Imported rows remain pending for ANCS and ISO even when linked to a native result. Never transfer compliance by equivalence.

Before implementation, test rejection of same-hostname/different-asset, same-asset/different-session, mismatched profiles, unbound CSV, altered digests, mixed simulation and unresolved conflicts. Include regression tests for unchanged standalone reports and native mapping totals.
