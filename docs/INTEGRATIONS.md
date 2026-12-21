# HardeningKitty CSV imports

Use one unmodified Audit export from one authorized machine and session. Check the collection log for completion, scope and warnings. Do not import finding lists, backups or Config exports.

CyberAudit-TN does not install, bundle or run HardeningKitty. See the [upstream instructions](https://github.com/scipag/HardeningKitty#readme), [report fields](https://github.com/scipag/HardeningKitty/blob/master/HardeningKitty.psm1#L1840-L1853), [CSV writer](https://github.com/scipag/HardeningKitty/blob/master/HardeningKitty.psm1#L3375-L3382) and [MIT licence](https://github.com/scipag/HardeningKitty/blob/master/LICENSE) (copyright 2020 scip ag).

## Import and verify

Run in a private local directory with fresh output names.

```powershell
cyberaudit integrations list
cyberaudit integrations import --provider hardeningkitty --input hardeningkitty-report.csv --output imported-audit.json
cyberaudit integrations report --input imported-audit.json --output-dir imported-reports --lang en
cyberaudit evidence verify --manifest imported-reports-manifest.json
```

- Use `--simulated` for test data. Add `--language-warning` if the collection log reports one. Review locale-dependent checks separately.
- Compare the CSV fingerprint with `Get-FileHash hardeningkitty-report.csv`. Record the printed JSON digest independently and supply it to the report command with `--sha256`.
- Keep the JSON beside the output folder. The manifest covers the JSON, HTML and both PDFs. Protect a separate copy.
- Unredacted JSON retains all input columns. Use `--redact` at import to omit raw rows and mask free text. For targeted masking, add `--config policy.json` with a policy such as `{"mode":"targeted","literals":["ExampleOrg"]}`.
- Review outputs before disclosure. Even masked data retains fingerprints, outcomes and duplicate metadata. Treat copied spreadsheet formulas as untrusted.

## Input format

```text
ID,Category,Name,Severity,Result,Recommended,TestResult,SeverityFinding,DefaultValue,Filter
```

| Field or limit | Rules |
|---|---|
| Headers | English ID, Name, Result and either TestResult or Severity. Case and surrounding spaces are ignored. |
| Format | Quoted CSV, comma or semicolon. UTF-8 or BOM-marked UTF-16. Use `--encoding cp1252` for confirmed Windows-1252 files. |
| Size | 2,000,000 input bytes, 5,000 records including blank lines, 40 columns |
| Text | 80 characters per header, 8,192 per value, 16,000,000 bytes for saved JSON |

Malformed quoting, ambiguous headers, wrong field counts and invalid encodings reject the import. The [combined workflow](UNIFIED.md) has stricter requirements.

## Interpret results

`Result` is the reported value and `Recommended` is the target. `SeverityFinding` takes precedence over `Severity`. The original verdict is stored separately from the normalized result.

| Evidence for a source pass or failure | Normalized status |
|---|---|
| Blank, whitespace or the provider's -NODATA- marker | unknown, even if a default is flagged |
| Populated Result with DefaultValue=True | review |
| Other populated Result | pass or fail according to the source |

- English and French verdicts are recognized. Unfamiliar verdicts remain unknown. If TestResult is absent, Severity can indicate a pass but cannot establish a failure.
- Check `default_used` before relying on a value. An absent DefaultValue column leaves fallback use uncertain.
- Confirm duplicates against every original field before masking. Similar names only suggest overlap. See [validation and conflict handling](HARDENINGKITTY_VALIDATION.md).
- For older masked imports without raw rows, populated pass/fail results require review and blanks remain unknown. Reimport the original to recover full context.
