# CyberAudit-TN

CyberAudit-TN is a cybersecurity and IT audit automation tool designed to simplify security assessments, identify configuration weaknesses, and support evidence-based auditing.

Built with Python, it automates security checks, identifies potential risks, and collects structured technical evidence, helping auditors reduce manual work and make more informed decisions.

The project currently supports Windows security assessments and aims to evolve into a cross-platform IT audit solution with Linux support, regulatory compliance mapping, risk assessment, and automated reporting, with a particular focus on the Tunisian regulatory context.

**10 Windows checks** · **238 passing tests** · **99.74% code coverage**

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

## Technologies and testing

Python and PowerShell run the checks. Typer and Rich provide the command-line interface, and Pydantic validates the data. GitHub Actions runs Ruff, Mypy and pytest.

The Windows test run with Python 3.13.2 recorded **238 passing tests** and **99.74% coverage**, including branches. The suite uses simulated Windows responses to test different outcomes. Compatibility across Windows editions still needs live testing.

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
- Map checks to verified Tunisian regulatory and ISO/IEC 27001 references.
- Add risk scoring that auditors can adjust for business impact.
- Generate French PDF reports with findings and recommendations.
