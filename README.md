# CyberAudit-TN

CyberAudit-TN is a Python command-line tool for local Windows configuration reviews. It runs 10 read-only checks, shows the results in a table and can save them as JSON.

I built this engineering student project to learn how IT auditors turn system settings into findings they can explain. I wanted to make routine reviews easier to repeat while keeping decisions about business needs and exceptions with the auditor.

## How it helps auditors

An auditor can use the summary to see which settings meet the project baseline, which need attention and which could not be checked. For example, the tool can summarize local administrator membership, but an auditor must decide whether that access is justified.

## Windows checks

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

## Installation

Use Windows with PowerShell and Python 3.11 or newer. Open PowerShell in the project folder and run these commands.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -c constraints-dev.txt -e .
cyberaudit doctor
```

## Run a local audit

Only review a computer you have permission to audit. The tool uses your current permissions and does not change Windows settings or request administrator access.

```powershell
cyberaudit checks list --native
cyberaudit scan --local --native
```

Without `--native`, the scan checks only the operating system and Python runtime. Read the status table even if the command exits successfully. A successful exit does not mean every security check passed.

## Export JSON results

To run the review and save the results, choose a private working folder and an unused filename.

```powershell
cyberaudit scan --local --native --output audit.json
```

The file includes session details, runtime results, Windows observations and a count for each status. The tool creates the file in the current folder and refuses to overwrite an existing file. Keep real audit results out of public repositories.

## Technologies and testing

Python and PowerShell handle the checks. Typer and Rich provide the command-line interface and tables. Pydantic validates data. The project uses pytest and pytest-cov for testing, Ruff for formatting and linting, Mypy for type checks and GitHub Actions for continuous integration.

**Windows validation with Python 3.13.2** - 238 tests passed with 99.74% code coverage, including branches. The tests use simulated Windows responses to cover different outcomes. Coverage measures the code exercised by tests and does not establish compatibility with every Windows edition.

To repeat the tests in the activated environment, run the following from the project folder.

```powershell
python -m pip install -c constraints-dev.txt -e ".[dev]"
pytest
```

## Current limitations

- Native checks cover the local Windows computer only. Linux currently has a manual questionnaire.
- Missing features or limited permissions can leave a check unassessed. Review these separately from confirmed failures.
- The baseline is specific to this project. Results do not certify compliance with ANCS requirements or ISO/IEC 27001.
- Findings require human review. The tool does not apply fixes.

## Future improvements

- Add native Linux support.
- Map checks to verified compliance references.
- Add risk scoring that auditors can adjust for business impact.
- Generate French PDF reports with findings and recommendations.
