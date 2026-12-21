# Combining Windows evidence

Combine a native Windows JSON and a HardeningKitty user Audit CSV only when an approved scope record binds both originals. Without independent authorization, keep the reports separate.

## Simulated example

Run in an activated environment from the project root. Use a fresh directory. The generated digest applies only to this fictional dataset.

```powershell
$dir = "private/demo"
$pin = python examples/unified_sample.py $dir
$inputs = @("--scope","$dir/scope.json","--trusted-sha256",$pin,"--native","$dir/native.json","--csv","$dir/audit.csv")
cyberaudit unified validate @inputs
cyberaudit unified build @inputs --output-dir "$dir/bundle" --lang en
cyberaudit evidence verify --manifest "$dir/bundle-manifest.json"
```

## Authorized collection

1. Obtain approval for one computer, signed-in profile, baseline and time window. Record separate device and profile UUIDs in a protected register.
2. In a private folder, run `cyberaudit scan --local --native --output native.json`. Record the version, times and session UUID. Bind the second collection to that session before starting.
3. Follow the [manual user Audit procedure](HARDENINGKITTY_VALIDATION.md). Stop if identity changes, policy blocks collection or the window expires.
4. Compare both file hashes with the log. Have the owner approve the [scope JSON](../src/cyberaudit/unified/models.py) and retain its SHA-256 in a separate trusted register.
5. Set `$dir` to the collection folder. Use the previously approved digest. Hashing an untrusted upload cannot establish authorization.

```powershell
# Run from the repository root. Set $dir to the authorized collection folder.
$pin = Read-Host 'Enter the approved scope SHA-256 from the separate register'
$inputs = @("--scope","$dir/scope.json","--trusted-sha256",$pin.ToLowerInvariant(),"--native","$dir/native.json","--csv","$dir/audit.csv")
cyberaudit unified validate @inputs
if ($LASTEXITCODE -ne 0) { throw 'Keep the evidence separate' }
cyberaudit unified build @inputs --sources docs/sources --output-dir "$dir/review" --lang fr --redact
if ($LASTEXITCODE -ne 0) { throw 'Review output was not completed' }
cyberaudit evidence verify --manifest "$dir/review-manifest.json"
```

## Required scope fields

| Record | Requirements |
|---|---|
| Authorization | Explicit permission and timezone-aware start and end times, at most 24 hours apart |
| Both providers | Same distinct nonzero asset, profile and session UUIDs. Exact file hash, provider version and collection interval within the window. Both simulation flags false for real evidence. |
| Native | `windows-device`, `runtime_and_native` export with session start and per-check times |
| HardeningKitty | `windows-user`, 0.9.4, Audit mode, approved user list digest, exact row count and `language_warning` from the collection log |

Use the original, single-run CSV. The combined workflow requires ID, Name, Result, TestResult and a boolean DefaultValue. It accepts the [standard fields](INTEGRATIONS.md) plus Timestamp, Baseline, ListName and Recommendation.

- Encoding may be `auto` or `cp1252`. Baseline and ListName, when present, must match the attested digest.
- Timestamps must include a timezone and fall within the provider interval. Otherwise the report labels the collection end.
- Validation checks consistency. The CSV alone cannot prove who collected it, on which device or whether the run completed.

## Interpretation and export

- Exact repeated rows with the same nonblank ID count once. Opposing verdicts with matching ID, title, category, expected value and filter form one manual review group.
- Raw rows remain searchable. Keyword overlaps never merge providers. Missing observations become `NOT_ASSESSED` and inferred defaults require manual review.
- The bundle contains `session.json`, `audit.html`, `en.pdf` and `fr.pdf`. Use `--dataset-only` to skip rendering. Filters leave PDF contents unchanged.
- Use `--redact` for strict suppression or add `--config policy.json` for targeted redaction. IDs, timestamps, hashes and outcomes can remain identifiable.
- Keep originals and outputs under the manifest parent. Protect an independent copy of the unsigned manifest. Use it for [risk review](RISK_ASSESSMENT.md).

## Optional local sources

`cyberaudit integrations check` compares six pinned files from the 0.9.4 distribution, including the MIT licence and signature file. Use `--root` to specify the extracted folder. This check cannot authenticate the whole archive. Import works without the distribution.

Use [reviewed sources](SOURCES.md) with the same input arguments to include local [framework decisions](FRAMEWORKS.md).

```powershell
cyberaudit integrations list
cyberaudit integrations check
cyberaudit unified frameworks --sources docs/sources --revisions
cyberaudit unified build @inputs --sources docs/sources --output-dir "$dir/mapped" --lang fr
cyberaudit evidence verify --manifest "$dir/mapped-manifest.json"
```
