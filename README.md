# CyberAudit-TN

CyberAudit-TN is a local Windows audit workspace for collecting read-only evidence, reviewing security findings and tracking remediation. Auditors can work in English or French and trace findings back to the original files.

![Audit overview showing simulated Windows and HardeningKitty findings](docs/images/gui-overview.png)

## Capabilities

- Run 10 Windows checks or import an existing assessment.
- Validate the scope, provenance and integrity of HardeningKitty Audit exports.
- Review 16 ANCS mappings and 15 conditional ISO/IEC 27001 mappings.
- Score risks by likelihood and impact, then track owners, due dates and closure evidence.
- Verify SHA-256 manifests and export HTML, PDF, JSON or CSV with configurable redaction.

![French risk register and severity matrix with simulated scores](docs/images/gui-risks-fr.png)

[Mobile view](docs/images/gui-mobile.png) · [Windows guide](docs/WINDOWS_GUI.md) · [CLI examples](docs/CLI_QUICKSTART.md) · [Risk methodology](docs/RISK_ASSESSMENT.md)

## Install and launch

Use Python 3.11 or later and a standard Windows account. Open PowerShell in the project folder.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -c constraints-dev.txt -e .
.\.venv\Scripts\Activate.ps1
cyberaudit gui
```

You can also double-click [CyberAudit-TN.cmd](CyberAudit-TN.cmd) after installation. Keep the console open and the private launch link confidential. Press Ctrl+C to stop the local server.

## Engineering and validation

Python, FastAPI, Uvicorn and SQLite serve the local HTML, CSS and JavaScript interface. Jinja2 and ReportLab generate reports.

| Check | Result |
|---|---|
| Automated tests | 494 passed · 97.92% combined statement and branch coverage |
| Edge with simulated data | 11 pages in English and French at desktop and mobile widths |
| Earlier authorized Windows collection | 10 native and 56 imported records retained |

## Scope and limitations

- [Windows checks](docs/WINDOWS_CHECKS.md) run without elevation. Some results require additional permissions. CyberAudit-TN never launches HardeningKitty or applies fixes.
- [Regulatory mappings](docs/FRAMEWORKS.md) support manual review. They establish neither compliance nor certification. ISO links require a matching licensed copy. See [official sources and editions](docs/SOURCES.md).
- Protect the local database, backups and exports with Windows access controls. Hashes are unsigned. Review redacted files before sharing.

[Evidence pairing](docs/UNIFIED.md) · [Import validation](docs/INTEGRATIONS.md) · [Test instructions](docs/WINDOWS_GUI.md#repeat-the-validation)
