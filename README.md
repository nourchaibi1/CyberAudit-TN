# CyberAudit-TN

CyberAudit-TN is a cybersecurity and IT audit automation tool designed to simplify security assessments, identify configuration weaknesses, and support evidence-based auditing.

Built with Python, it automates security checks, identifies potential risks, and collects structured technical evidence, helping auditors reduce manual work and make more informed decisions.

The project supports local Windows assessments and maps saved results to the Tunisian ANCS audit framework. Native Linux support, risk scoring and automated reports are planned.

**Version 0.3.0** · **10 Windows checks** · **259 passing tests** · **99.49% coverage**

The project owner verified **9 ANCS references** and **11 mappings** locally. This review confirms the citations and the relevance of each link. It does not certify a computer's compliance.

## Why I built it

Manual Windows reviews often involve checking several settings screens and copying results into audit notes. I built CyberAudit-TN to make that work repeatable and keep each observation alongside its assessment.

IT auditors can use the JSON export to document findings and follow up on missing evidence. Security teams can review settings that fall outside the project baseline. For example, the tool summarizes local administrator membership and leaves the decision about who needs access to the auditor.

## Windows checks available today

| Check | What it reviews |
| --- | --- |
| Microsoft Defender | Antivirus and real-time protection |
| Windows Firewall | Domain, Private and Public profiles |
| SMBv1 | Whether the server allows this older file-sharing protocol |
| User Account Control | Whether UAC is enabled and how administrators are prompted |
| Password policy | Minimum password length |
| Account lockout | Failed sign-in limit and lockout duration |
| Local administrators | Group membership summary for manual review |
| BitLocker | Protection of the Windows system drive |
| Windows Update | Automatic update policy and service settings |
| Remote Desktop | Remote access settings and Network Level Authentication |

## Quick start

### Install on Windows

With Git and Python 3.11 or newer installed, open PowerShell.

```powershell
git clone https://github.com/nourchaibi1/CyberAudit-TN.git
cd CyberAudit-TN
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -c constraints-dev.txt -e .
cyberaudit doctor
```

### Run a local audit

Only review a computer you have permission to audit. The tool uses your current permissions and does not change Windows settings or request administrator access.

```powershell
cyberaudit checks list --native
cyberaudit scan --local --native
```

Include `--native` for Windows checks. Without it, the command only checks the operating system and Python runtime. Review the status table even when the command exits successfully.

### Export JSON results

To save results during the review, run this command in a private folder with an unused filename.

```powershell
cyberaudit scan --local --native --output audit.json
```

The JSON file contains session details, runtime results, Windows observations and counts by status. Keep real audit results out of public repositories.

### Map saved Windows results to ANCS

The offline mapper connects existing Windows observations to the ANCS audit reference v3.1 dated 18 September 2023. It reads a saved native export without repeating the audit.

```powershell
cyberaudit compliance list
cyberaudit compliance map --input audit.json
cyberaudit compliance map --input audit.json --output mapping.json
```

The export includes printed pages, rationale, limitations and the original technical status. For example, one local administrator observation supports two separate reviews of access rights and privileged access. Missing observations remain `NOT_ASSESSED`. Every control requires manual review, even when a check passes. The tool produces no overall compliance percentage.

A fresh clone shows all mappings as drafts because the source PDFs and verification decisions stay private. They remain drafts until the owner verifies the local source and approves the references and mappings. Add `--sources docs/sources` to either command to apply those decisions. See the [review workflow](docs/REGULATORY_KNOWLEDGE_BASE.md).

## Technologies and testing

Python and PowerShell run the checks. Typer and Rich provide the command-line interface, and Pydantic validates the data. GitHub Actions runs Ruff, Mypy and pytest.

The Windows test run with Python 3.13.2 recorded **259 passing tests** and **99.49% coverage**, including branches. The suite uses simulated Windows responses to test different outcomes. Compatibility across Windows editions still needs live testing.

To repeat the tests, run these commands in the project folder with the virtual environment active.

```powershell
python -m pip install -c constraints-dev.txt -e ".[dev]"
pytest
```

## Current limitations

- Native checks cover the local Windows computer only. Linux currently has a manual questionnaire.
- Missing features or limited permissions can leave a check unassessed. Review these separately from confirmed failures.
- The baseline is specific to this project. Results do not certify compliance with ANCS requirements or ISO/IEC 27001.
- Findings require human review. The tool does not apply fixes.

## Planned improvements

- Add native Linux support.
- Extend mapping to Tunisian legislation and independent ISO/IEC 27001 references after source review.
- Add risk scoring that auditors can adjust for business impact.
- Generate French PDF reports with findings and recommendations.
