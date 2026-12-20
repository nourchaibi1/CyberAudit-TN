# Offline assessment imports

See the [real-report validation guide](HARDENINGKITTY_VALIDATION.md) for the tested environment, duplicate review and proposed collection design. For a combined session, see the [unified workflow](UNIFIED.md).

Use only authorized Windows evidence. Supply one unmodified Audit report from one machine and collection session per import. Check that the source contains no appended runs before importing. The CSV does not reliably establish scope. Standalone imports stay separate. The unified workflow requires the original CSV, native JSON and independently trusted collection record.

## Workflow

Run in a private local directory with the installed CLI. Use fresh output names.

```powershell
cyberaudit integrations list
cyberaudit integrations import --provider hardeningkitty --input hardeningkitty-report.csv --output imported-audit.json
cyberaudit integrations report --input imported-audit.json --output-dir imported-reports --lang en
cyberaudit evidence verify --manifest imported-reports-manifest.json
```

Keep the JSON beside the new output directory. The directory contains audit.html, en.pdf and fr.pdf. The offline HTML switches languages, searches findings, filters statuses and embeds both PDFs. French is the initial language unless changed. The native report and ANCS mapping commands still take native evidence only.

The importer fingerprints the exact CSV bytes and prints the new JSON digest. Record that digest separately and pass it to the report command with `--sha256` to require a match. Compare the source fingerprint with `Get-FileHash hardeningkitty-report.csv`. The unsigned manifest covers the JSON and three outputs. Its session UUID identifies this import only. Protect the manifest separately. A digest cannot authenticate a source.

Default JSON includes all source columns. Add `--redact` at **import** to mask free text and omit raw rows before saving or rendering. For targeted suppression add `--config policy.json` with e.g. `{"mode":"targeted","literals":["ExampleOrg"]}`. Targeted detection can miss sensitive values. Both modes retain the source fingerprint, technical outcomes, priority flags and duplicate/review metadata. Review before sharing. Keep evidence outside Git. No spreadsheet files are generated. Treat formula-like text as untrusted when copying into spreadsheets.

Use `--simulated` on import for synthetic evidence. Automated tests use synthetic fixtures. A separate [user-scope field validation](HARDENINGKITTY_VALIDATION.md) covered one official HardeningKitty 0.9.4 CSV.

### Reading the results

Adapter 1.1 retains the exact TestResult in `original_status` and computes `status` separately. Raw Result remains in `observed` for compatibility. Check `default_used` before treating it as a direct observation. Strict redaction hides free text including the original verdict. Keep the original privately for verification.

| Evidence for a source pass or failure | Normalized status |
|---|---|
| Blank, whitespace or the provider's -NODATA- marker | unknown, even if a default is flagged |
| Populated Result with DefaultValue=True | review |
| Other populated Result | pass or fail according to the source |

Missing values and inferred defaults cannot create priority findings. An absent DefaultValue column leaves fallback use unverified. A source error or inapplicable outcome retains its own status. Report totals and filters use normalized statuses. Source verdicts are shown per row when available.

If the **collection log** records a language warning, add `--language-warning` to the import command, including redacted imports. This operator-supplied flag is independent of `--lang`. Without it reports prompt readers to inspect the log. The CSV cannot prove that no warning occurred. Review locale-dependent checks against the effective settings before relying on them.

Reimport the original CSV into a fresh JSON file to capture the warning and current normalization. The report command can also read 1.0 exports. It validates the old data and recomputes statuses in memory from intact raw rows. For older masked exports without raw evidence it sends populated pass/fail results to review and blank results to unknown. Existing files and manifests remain unchanged.

## HardeningKitty

See scip ag’s [HardeningKitty instructions](https://github.com/scipag/HardeningKitty#readme), [report construction](https://github.com/scipag/HardeningKitty/blob/master/HardeningKitty.psm1#L1840-L1853), [CSV export](https://github.com/scipag/HardeningKitty/blob/master/HardeningKitty.psm1#L3375-L3382) and [MIT license](https://github.com/scipag/HardeningKitty/blob/master/LICENSE) (copyright 2020 scip ag). No upstream module or baseline is bundled, installed or executed. Only Audit exports are intended. Do not supply finding lists, backups, logs or Config exports. Mode cannot always be detected from headers.

The upstream comma-delimited layout is

```text
ID,Category,Name,Severity,Result,Recommended,TestResult,SeverityFinding,DefaultValue,Filter
```

- Header matching ignores case and surrounding whitespace. Require ID, Name, Result and either TestResult or Severity. Quoted CSV, semicolon derivatives, UTF-8 with or without BOM and BOM-marked UTF-16 are accepted. Specify `--encoding cp1252` for legacy Western Windows text. Lost characters cannot be recovered. English column names are required even on French Windows.
- Result is observed evidence and Recommended is the expected value. SeverityFinding takes precedence over Severity. Extra columns survive in unredacted JSON. Optional Baseline or ListName, Timestamp and Recommendation are displayed when supplied. No filename inference or invented collection time.
- Passed, Failed, Error, Not applicable and N/A are recognized, as are Réussi, Échec, Erreur and Non applicable. Blank or unfamiliar verdicts stay unknown. Only when TestResult is absent can Severity equal to Passed supply a pass. Severity alone never implies failure. Explicit failures with high or critical source severity appear first. This is a display filter without risk scoring.
- Empty cells remain empty. Invalid encodings, ambiguous headers, incorrect field counts and malformed quoting reject the import. Limits are 2,000,000 input bytes, 5,000 data records including blank lines, 40 columns, 80 characters per header, 8,192 characters per value and 16,000,000 bytes for saved import JSON.

## Equivalence and scope

Within one file, an identical nonblank ID and exact equality of **every** original parsed field confirm a duplicate. Compare before redaction. Retain every record and link repeats to the first finding. Counts exclude linked repeats. Distinct records with the same ID count separately and require review. Empty IDs never collapse.

English and French title/category keywords in `integrations/hardeningkitty.py` flag possible native overlaps such as firewall profiles or UAC. These suggestions may miss matches or be overinclusive. No cross-provider equivalence is verified. Standalone imports have no regulatory assignments. The unified workflow separately evaluates [draft and verified links](FRAMEWORKS.md).

## Extending the importer

The Provider protocol defines metadata, file formats, input size limits, parsing and saved-result validation. Register adapters in `integrations/registry.py`, normalize into Assessment and Finding, and test malformed evidence, provenance, redaction and equivalence separately. Only HardeningKitty CSV is available. The listed version describes the adapter.

The CLI and future callers share `integrations.registry.ingest_file`. It reads one bounded local artifact, checks the returned provider, source fingerprint, simulation flag and redaction mode, then validates the assessment. It never discovers or invokes executables. Any future collector should run separately with explicit authorization and bind its artifact hash to the approved collection scope before ingestion. An import UUID alone cannot authorize a merge.
