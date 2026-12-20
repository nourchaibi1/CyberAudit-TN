# CyberAudit-TN

**v0.8.0 · 436 tests passed · 99.05% coverage**

CyberAudit-TN runs read-only Windows checks and imports authorized assessment evidence offline. It produces interactive HTML and downloadable French and English PDFs with configurable redaction and SHA-256 integrity verification.

![Windows audit dashboard](docs/images/image.png)

## What runs locally

- **Native checks.** Ten checks cover Defender, Firewall, SMBv1, Remote Desktop, UAC, password and lockout policies, local administrators, BitLocker and Windows Update. The native catalog covers nine ANCS references.
- **Optional imports.** The [HardeningKitty importer](docs/INTEGRATIONS.md) preserves source verdicts and flags missing or inferred evidence. Automatic HardeningKitty execution is disabled. Supply an existing authorized Audit CSV.
- **Unified Windows dashboard.** [Combine authorized evidence](docs/UNIFIED.md) using an independently trusted scope record. Explore provider results, conflicts and evidence links in an offline bilingual dashboard.
- **Framework review.** The [reviewed inventory](docs/FRAMEWORKS.md) links 16 mappings to 10 ANCS controls and 15 mappings to 8 ISO/IEC 27001:2022 Annex A controls. Filter each framework separately. Verification requires [local sources and private approvals](docs/SOURCES.md). Technical results establish neither regulatory compliance nor ISO certification.

**Planned work** includes broader assessment coverage. The implemented workflow targets Windows.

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

## Unified reporting

One authorized, non-admin Windows session produced **66 real assessment records** across 10 native checks and 56 HardeningKitty 0.9.4 user assessments. Both providers shared a validated device, profile, session and collection window. Reconciliation found no duplicates or conflicts. These records do not establish regulatory compliance.

Follow the [unified workflow](docs/UNIFIED.md) to run a synthetic example with duplicates and conflicts or validate a real collection. Protect trusted hashes separately and review redacted files before sharing.

## Author

**Nwira**
