# CLI quick start

Run these examples in the installed environment. Keep evidence and generated files in a private folder. [Windows GUI instructions](WINDOWS_GUI.md) are available for the same workflows.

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

## Risk review

Start with a trusted [unified assessment](UNIFIED.md) manifest. Use a fresh output directory. Add `--decisions` with an [auditor review file](RISK_ASSESSMENT.md) to supply scores, owners and treatment decisions.

```powershell
$manifest = "private/assessment/unified-manifest.json"
cyberaudit risk list --manifest $manifest
cyberaudit risk assess --manifest $manifest --output-dir private/assessment/review --redact
cyberaudit evidence verify --manifest private/assessment/review-manifest.json
```

Keep manifests and original inputs together. Protect a separate trusted copy of each manifest.
