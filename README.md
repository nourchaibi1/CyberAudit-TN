# CyberAudit-TN v1.4.0

CyberAudit-TN is a local Windows workspace for security audits. Collect evidence, assess controls, review risks and plan remediation in English or French.

Choose **Start Audit** to follow the [seven-step guide](docs/GUIDED.md). Use **Resume audit** to continue a saved session. Each module also opens independently.

![Mapping dashboard with simulated Windows evidence](docs/images/v1.4-mapping-dashboard-en.png)

## Main features

- Compare [NIST CSF 2.0 profiles](docs/NIST.md) across 106 outcomes. Review gaps using seven approved evidence references.
- Review [suggested risk scores](docs/ASSISTED.md) with supporting evidence and missing inputs.
- Run ten read-only [Windows checks](docs/WINDOWS_CHECKS.md) and [validate HardeningKitty Audit CSV imports](docs/INTEGRATIONS.md).
- Record the local network configuration and inventory assets through authorized Nmap XML imports.
- Review [93 controls per framework](docs/assessment-v1.1.md), attach evidence and link findings to shared risks.
- [Score risks and track treatment](docs/risk-v1.1.md) with a configurable 5×5 matrix, dated verification and explicit acceptance.
- Select modules for an [offline HTML dashboard, bilingual PDFs, JSON and CSV](docs/WINDOWS_GUI.md#evidence-and-disclosure). Verify evidence with SHA-256.

![Expanded finding details in French](docs/images/v1.4-finding-details-fr.png)

V1.4 views: [assisted questionnaire](docs/images/v1.4-assisted-questionnaire-en.png) · [grouped review](docs/images/v1.4-grouped-review-en.png) · [assisted risk](docs/images/v1.4-assisted-risk-fr.png) · [mobile questionnaire](docs/images/v1.4-questionnaire-mobile-fr.png)

[Questionnaire](docs/images/gui-questionnaire-en.png) · [Asset inventory](docs/images/gui-inventory-fr.png) · [Report summary](docs/images/report-summary.png) · [Mobile](docs/images/gui-mobile.png)

## References and limits

ANCS v3.1 and ISO/IEC 27002:2022 provide security assessment references. ISO/IEC 27001:2022 links are optional and require an authorized matching source. The risk workflow uses ISO/IEC 27005:2018 guidance, superseded by ISO/IEC 27005:2022.

[Technical mappings](docs/mapping-review-v1.1.md) identify potential evidence. Regulatory conclusions require human review. The tool cannot establish compliance or certification. See [source editions and licences](docs/SOURCES.md) and [mapping verification](docs/FRAMEWORKS.md).

CyberAudit-TN does not run Nmap, HardeningKitty or remediation commands. Protect the local database, backups and reports. Hashes are unsigned. Check redaction before sharing.

## Install and launch

Use Python 3.11 or later and a standard Windows account. Open PowerShell in the project folder.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -c constraints-dev.txt -e .
.\.venv\Scripts\Activate.ps1
cyberaudit gui
```

You can also double-click [CyberAudit-TN.cmd](CyberAudit-TN.cmd) after installation. Keep the console open and the private launch link confidential. Press Ctrl+C to stop the local server.

## Technology and validation

Python, FastAPI, Uvicorn and SQLite support the local service. The interface uses HTML, CSS and JavaScript. Reports use ReportLab and HTML templates.

Version 1.3.0 passed 590 tests on Windows with 96.69% combined statement and branch coverage. Version 1.4.0 passes 605 tests with 95.91% combined statement and branch coverage. See the [release notes](docs/RELEASE_NOTES_1.4.0.md) for checks and remaining limits. No live host assessment was performed.

[Windows guide](docs/WINDOWS_GUI.md) · [CLI quick start](docs/CLI_QUICKSTART.md) · [Evidence pairing](docs/UNIFIED.md) · [Repeat the checks](docs/WINDOWS_GUI.md#repeat-the-validation)
