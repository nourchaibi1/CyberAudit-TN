# Validating a HardeningKitty import

An earlier authorized collection on one French Windows user profile retained 56 records and all 560 source fields. The collector warned about language-dependent checks. This validates import fidelity for that capture only.

## Manual collection

Prefer an existing approved Audit export. For a new collection, confirm written authorization, account, device, time window and retention policy.

1. Obtain HardeningKitty 0.9.4 from the [official repository](https://github.com/scipag/HardeningKitty) at an approved commit. Verify the archive and [user baseline](https://github.com/scipag/HardeningKitty/blob/master/lists/finding_list_0x6d69636b_user.csv) against trusted copies.
2. Follow the [publisher instructions](https://github.com/scipag/HardeningKitty#readme). Open a standard PowerShell session in the extracted folder. Confirm access controls on the working directory.
3. The following manual command reads user settings and writes evidence. Stop if policy blocks it. Do not elevate or bypass restrictions.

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

Record the session, device and profile aliases, UTC times, hashes, versions, locale, warnings and completion status privately. The [writer](https://github.com/scipag/HardeningKitty/blob/master/HardeningKitty.psm1#L3375-L3382) appends rows. Always use a new filename and quarantine partial or appended exports.

## Verify the import

This comparison requires private, unredacted JSON. If policy prohibits it, follow the [masked import procedure](INTEGRATIONS.md) and document that full comparison was skipped.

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

## Acceptance checklist

- Confirm the original CSV hash, the independently retained JSON digest and all [upstream fields](https://github.com/scipag/HardeningKitty/blob/master/HardeningKitty.psm1#L1840-L1853). Use a matching decoder for legacy encodings.
- Reconcile counted rows plus duplicates against the input. Check unexpected verdicts, defaults and language warnings.
- Compare both dashboard languages and PDFs. Repeat in a fresh folder with `--redact` and inspect all outputs for sensitive content.
- Retain the review date, versions, counts, exceptions and outcome privately.

## Duplicates and conflicts

| Input | Current handling | Review consequence |
|---|---|---|
| Identical nonblank ID and every field equal | Link later copies to the first before masking | Count once, inspect provenance for appended runs |
| Same ID, opposite verdicts or differing observations | Retain distinct rows and flag repeated ID | No winner selected. Both affect status totals |
| Same ID, different filter, baseline or metadata | Same general review flag | May be distinct controls rather than a contradiction |
| Blank ID or differing ID spelling | No exact collapse | Possible duplicates remain counted |
| Similar native name or category | Keyword suggestion only | Cannot establish equivalence |

Standalone imports flag repeated IDs. [Unified reports](UNIFIED.md) group comparable opposing results for manual review.
