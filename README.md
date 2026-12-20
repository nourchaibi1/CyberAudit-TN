# CyberAudit-TN

**v0.6.0 · 394 tests passed · 99.01% coverage**

CyberAudit-TN runs read-only Windows checks and imports authorized assessment evidence offline. It produces interactive HTML and downloadable French and English PDFs with configurable redaction and SHA-256 integrity verification.

![Windows audit dashboard](docs/images/image.png)

## What runs locally

- **Native checks.** Ten checks cover Defender, Firewall, SMBv1, Remote Desktop, UAC, password and lockout policies, local administrators, BitLocker and Windows Update. The ANCS catalog contains nine locally verified references and eleven mappings. New installations show draft mappings until source verification.
- **Imported assessments.** The [HardeningKitty importer](docs/INTEGRATIONS.md) reads an existing Audit CSV. It preserves source verdicts, flags missing or inferred evidence and generates separate reports. Imported findings receive no automatic regulatory mappings.
- **Planned orchestration.** [Authorized tool execution and unified reporting](docs/HARDENINGKITTY_VALIDATION.md#4-proposed-optional-execution-architecture) are proposals. CyberAudit-TN does not install or run HardeningKitty.

## Install on Windows

Use Python 3.11 or later and Git.

```powershell
git clone https://github.com/nourchaibi1/CyberAudit-TN.git
cd CyberAudit-TN
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -c constraints-dev.txt -e .
```

## Native audit

```powershell
cyberaudit scan --local --native --output audit.json
cyberaudit compliance map --input audit.json --output mapping.json
cyberaudit report --input mapping.json --audit-input audit.json --format all --lang en --output-dir reports --redact
Invoke-Item .\reports\audit-en.html
```

## Import an authorized CSV

Run in a private folder with fresh output names. Add `--language-warning` to the import if the collection log recorded one.

```powershell
cyberaudit integrations import --provider hardeningkitty --input audit.csv --output imported.json --redact
cyberaudit integrations report --input imported.json --output-dir imported-reports --lang fr
cyberaudit evidence verify --manifest imported-reports-manifest.json
```

## Field validation

One non-admin HardeningKitty 0.9.4 user audit on French Windows yielded 56 rows. All 560 source fields matched the unredacted import. Both report languages, embedded PDFs, strict redaction and manifests were verified.

| Source verdict | Pass | Fail | Manual review | Unknown |
|---|---:|---:|---:|---:|
| Passed (4) | 2 | 0 | 2 | 0 |
| Failed (52) | 0 | 3 | 38 | 11 |

Forty results used populated baseline defaults and eleven lacked observed values. The collector warned about language-dependent checks. Verify the three remaining deviations locally. This single profile cannot establish machine-wide security or regulatory compliance.

Protect trusted hashes separately and review redacted files before sharing.

## Author

**Nwira**
