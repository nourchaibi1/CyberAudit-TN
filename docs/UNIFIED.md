# Unified Windows workflow

## Optional dependency verification

The optional command `cyberaudit integrations check` compares the module, module metadata, MIT license, user list, list manifest and detached signature bytes to six SHA-256 pins from the previously verified scip ag 0.9.4 distribution. Use `--root` to specify its extracted directory. This is a file comparison, not a fresh certificate or whole-archive verification. Import works without that directory.

Direct execution remains disabled. The previous manual run needed an interactive publisher decision and a private temporary directory ACL unavailable in the sandbox. The CSV cannot attest authorization or single-run completeness. Never change policy or elevate to make orchestration work. See [collection guidance](HARDENINGKITTY_VALIDATION.md) and [standalone import](INTEGRATIONS.md).

## Reproduce a simulation

From the repository root in the installed environment, choose a fresh private folder. This example intentionally creates fictional rows, including invented test IDs for conflict and overlap coverage. The baseline hash selects the simulated rule set. No live assessment, genuine session or verified asset is implied.

```powershell
$dir = "private/demo"
$pin = python examples/unified_sample.py $dir
$inputs = @("--scope","$dir/scope.json","--trusted-sha256",$pin,"--native","$dir/native.json","--csv","$dir/audit.csv")
cyberaudit unified validate @inputs
cyberaudit unified build @inputs --output-dir "$dir/bundle" --lang en
cyberaudit evidence verify --manifest "$dir/bundle-manifest.json"
```

The new directory contains session.json, audit.html, en.pdf and fr.pdf. Use `--dataset-only` to skip rendering. Use `--redact` for strict suppression or add `--config policy.json` for targeted field suppression. Rebuild in a new directory. Redaction precedes JSON serialization and both renderers. Originals stay unchanged. Session UUIDs, timestamps, source hashes, technical outcomes and link metadata remain correlatable. Review before sharing. Keep all originals and the new directory under the manifest's parent. The manifest lists each file with byte size and SHA-256. Protect it separately. Unsigned hashes cannot establish authorship.

## Real collection gate

### Establishing trust on one authorized computer

1. Before collection, have the owner approve one Windows computer, one signed-in profile, the device checks, the user Audit list and a UTC window. Record distinct, nonzero inventory and profile UUIDs in a protected register. For a single-owner workstation, randomly assigned aliases are suitable only if the owner records their binding to that device and account before either run. Do not put account names, serial numbers or raw Windows identifiers in reports.
2. Verify the current computer and profile against the register. Use an empty, access-controlled local folder outside version control. Check the approved module, list and license with `cyberaudit integrations check`. Run the authorized native scan from the evidence folder with `cyberaudit scan --local --native --output native.json`. Record its exact session UUID, start timestamp, completion time and installed package version. Bind the second collection to that UUID before starting it.
3. Recheck the same computer, account and window before and after each collection. Follow the [user Audit procedure](HARDENINGKITTY_VALIDATION.md) for one new CSV. Record UTC start and completion, version, list hash, warnings, count and completion status. Stop on identity changes, policy blocks, incomplete runs or an expired window. Never append a second run to the same CSV.
4. Check both original file digests against the collection log. The owner or trusted collector writes a new scope record using the fields below, with both simulation flags false. The native end must cover every check. The CSV end is a collection bound, never proof of an individual observation time. Do not turn a simulated file into evidence by editing flags.
5. Confirm the bindings and protect the scope digest independently, for example in an owner-controlled audit register. A digest stored only beside the evidence cannot detect a coordinated replacement. Supply that previously retained digest to the following commands. Keep the manifest separately after verification.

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

The same offline HTML switches between French and English and embeds both PDFs. Review restricted evidence only in its private folder. Strict redaction removes original free text from the shared rendering. Keep the original evidence for independent review.

### Execution limits

There is no automatic collector. A matching distribution hash does not grant permission or establish publisher trust. Windows can require an interactive publisher decision and block creation of the tool's restricted temporary folder. The application does not answer prompts, change execution policy, elevate, install a module or apply remediation. A standard user's HKCU findings do not establish device-wide policy. Permission-denied native probes remain explicit limitations. The collection log, not the CSV or chosen report language, determines the language warning.

### Required collection record

Use only a pre-existing, independently trusted collection record. Never generate a fresh digest from an untrusted record and call it authorization. The simulation above shows the exact JSON shape. For real use, the owner must attest to both artifacts and supply the scope file's SHA-256 over a separate trusted channel. The tool checks that assertion for consistency. It cannot independently authenticate the operator, identify a device from CSV, or detect deliberately false attestations.

- Require explicit authorization and an agreed start and end with timezone, at most 24 hours apart. Both records must fit wholly inside. Distinct nonzero opaque UUIDs bind inventory asset, profile and session. Use the native session UUID as the shared session, and record the same confirmed user context for the device assessment and the user report.
- Bind each record to exact original SHA-256, provider version, collection start and end, and simulation flag. Native scope is windows-device. Supply the native runtime_and_native export with explicit session start and per-check times. HardeningKitty scope is windows-user, version 0.9.4, mode Audit. Require the user baseline SHA-256, exact record count and log-based language_warning boolean. Optional encoding is auto or cp1252. Supply the original Audit CSV, never a masked derivative. A Timestamp column requires aware ISO dates within the provider interval. Otherwise the explicit collection end is labeled as such. A Baseline or ListName value must equal the attested baseline digest.
- Confirm the CSV is a single run. If any identity, version, profile, mode or time binding is missing, keep reports separate. Do not retrofit identities to older exports.

### Paired field validation

A fresh, authorized, non-elevated collection bound the native session and one verified user Audit list to the same workstation and signed-in profile. Local aliases were assigned before collection. Device and account continuity were checked at the collection boundaries. The collector retained the scope digest at creation and supplied it to validation and rendering. This was a single-operator check, without independent identity attestation or a digital signature.

All 10 native and 56 imported observations were retained. No identical rows, opposing verdict groups or keyword overlap hints were found in this pair. That finding is limited to the implemented rules. It does not prove 66 independent security controls. Duplicate and contradiction paths were exercised separately on synthetic evidence. The full and strictly redacted bundles passed manifest checks and offline browser checks in both languages. All four PDFs were checked for assessment IDs, mapping IDs and the language warning. Collection remained manual.

## Reading the dashboard

The dashboard counts distinct records and groups comparable conflicts. Exact repeats of a nonempty HardeningKitty ID with identical original fields in the same CSV count once. Every raw row remains searchable. Contradictory normalized pass/fail records with matching ID, title, category, expected value and filter are retained, grouped and assigned manual review. Different contexts and native keyword matches are review hints. No cross-provider equivalence was demonstrated for the user baseline and native device checks, so none are collapsed. A global count of unique underlying controls is unavailable.

The dataset separates original verdict, normalized provider result and reconciled status. Unknown maps to NOT_ASSESSED, inferred defaults to MANUAL_REVIEW, and diagnostic states remain separate. Native failures and partials plus nonconflicting high/critical imported failures are highlighted without numerical scoring. Status and category charts exclude exact repeats and count each unresolved conflict group once as manual review. Search results include copies and conflicts. PDFs represent the entire snapshot regardless of current filters.

## CSV requirements and framework review

The combined workflow requires ID, Name, Result, TestResult and a true/false DefaultValue indicator. It recognizes the ten standard report headers plus Timestamp, Baseline, ListName and Recommendation. Other headers are rejected to avoid ignoring contradictory scope information. Standalone ingestion retains its more permissive format support.

Use the same inputs above with an explicit optional source directory to load local owner decisions. Only the protected original source directory should supply approvals. Without it ANCS links remain drafts and ISO links are unavailable. The reviewed private ISO PDF enables 15 links in the example. See [sources](SOURCES.md) for local verification requirements. Framework and approval filters also narrow the visible links and review cards. Both PDFs retain the full session and separate framework totals. Review the [framework definitions and owner decision process](FRAMEWORKS.md).

```powershell
cyberaudit integrations list
cyberaudit integrations check
cyberaudit unified frameworks --sources docs/sources --revisions
cyberaudit unified build @inputs --sources docs/sources --output-dir "$dir/mapped" --lang fr
cyberaudit evidence verify --manifest "$dir/mapped-manifest.json"
```

The example yields ten native and eight imported rows. One identical repeat leaves seventeen records. Two conflicting rows form one manual-review group, leaving sixteen assessments in the charts. One possible firewall overlap remains separate. The final chart counts six passes, four manual reviews, two not assessed, two failures, one partial and one insufficient-permissions result. The simulated session includes examples of all five additional ANCS links. It does not validate those mappings or establish production coverage.
