# CyberAudit-TN

CyberAudit-TN helps IT auditors review Windows settings, link technical evidence to Tunisia’s ANCS audit framework and produce reports in English and French.

**Version 0.5.0** · **10 Windows checks** · **358 passing tests** · **99.23% coverage**

![Simulated dashboard showing technical results, draft ANCS mappings and two priority findings](docs/images/simulated-dashboard.png)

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

## Offline reports

Install or refresh the package from the project folder with the virtual environment active. Use the mapping JSON from the previous step as input.

```powershell
python -m pip install -c constraints-dev.txt -e .
cyberaudit report --input mapping.json --format html --lang en --output audit-en.html
cyberaudit report --input mapping.json --format pdf --lang fr --output audit-fr.pdf
cyberaudit report --input mapping.json --audit-input audit.json --format all --lang fr --output-dir reports
```

Choose `en` or `fr` for either format. The combined command creates `audit-fr.html`, `audit-fr.pdf` and `audit-en.pdf`. Each HTML file works on its own. Open it in a browser to switch languages, search, sort, filter, expand evidence, print or download either embedded PDF. Printing and downloads include the full report. Existing files are protected.

The mapping file contains statuses and collection times. Add `--audit-input` with the matching original Windows export to include expected and observed values, environment details and the session start. Otherwise, the report labels missing text and uses the earliest available observation time. Evidence stays in its original language.

Priority findings highlight FAIL and PARTIAL results. Select a card to open the evidence. Each check counts once, even when linked to several controls. ANCS citations open the public reference online. All other report features work offline.

Reports show verification recorded in the saved file. Regulatory assessments require manual review. No risk or compliance score is calculated.

**Privacy** — Reports are confidential. Share only reviewed, simulated examples. Run `python examples/build_samples.py` to generate the four sample files alongside the script when those filenames are unused. Git ignores generated HTML and PDFs.

## Evidence integrity and redaction

Use a private local folder. From the directory containing the original Windows audit and its matching ANCS export, record the input files before reporting.

```powershell
cyberaudit evidence hash --input audit.json
cyberaudit evidence hash --input audit.json --input mapping.json --manifest baseline.json
cyberaudit evidence redact --input audit.json --output sanitized-audit.json
```

Protect a trusted copy of the baseline separately. SHA-256 detects changes when compared with a trusted digest. An unsigned manifest cannot prove authorship or stop someone from replacing both a file and its hash.

Generate a redacted report from the original inputs and verify the final files.

```powershell
cyberaudit report --input mapping.json --audit-input audit.json --format all --lang fr --output-dir reviewed --redact --trusted-manifest baseline.json --manifest evidence-manifest.json
cyberaudit evidence verify --manifest evidence-manifest.json
```

- The report shows the session, original input digests, comparison status and redaction mode. Without `--trusted-manifest`, it labels the hashes as calculated only. A mismatch stops generation.
- The optional output manifest records relative filenames, types, byte counts, SHA-256 digests, session ID, UTC creation time and application version. Final report hashes stay outside the reports. Keep the manifest beside or above every file it lists. Verification returns 0 for a match, 1 for changed, missing or unreadable files and 2 for invalid input.
- Strict redaction keeps the Windows family, an exact major release of 10 or 11 and a recognized CPU architecture (AMD64, ARM64 or x86). It masks unknown values, build strings, the Python version and free-text expected and observed values. Technical statuses, control references and recommendations stay intact. Mapping files contain no raw observations.
- To retain more detail, add `--config policy.json` to `evidence redact` or `report --redact`. A private policy such as `{"mode":"targeted","literals":["EXAMPLE-PC","demo-user"]}` masks whole fields containing configured names or recognized patterns for accounts, hosts, email, IP addresses, paths, credentials and tokens.

Redaction runs before rendering, including both PDFs embedded in HTML. Regenerate existing reports from JSON to redact them. Targeted filtering can miss unfamiliar formats. Neither mode guarantees anonymity. Timestamps, identifiers, filenames and digests may allow correlation. Inspect every copy before sharing. Original files are never overwritten.

## Technologies and testing

Python and PowerShell run the checks. Typer and Rich provide the command-line interface. Jinja2 and ReportLab use the same Pydantic data and translations. GitHub Actions runs Ruff, Mypy and pytest.

On Windows with Python 3.13.2, **358 tests passed** with **99.23% coverage**, including branches. The suite uses simulated Windows responses. Compatibility across Windows editions still needs live testing.

To repeat the tests, run these commands in the project folder with the virtual environment active.

```powershell
python -m pip install -c constraints-dev.txt -e ".[dev]"
pytest
```

The optional browser check requires installed Chrome and the generated samples. Install Playwright with `python -m pip install -e ".[browser]"` and run `python tools/check_reports.py examples .venv/browser-review`. This check runs separately from pytest.

## Current limitations

- Native checks cover the local Windows computer only. Linux currently has a manual questionnaire.
- Missing features or limited permissions can leave a check unassessed. Review these separately from confirmed failures.
- The baseline is specific to this project. Results do not certify compliance with ANCS requirements or ISO/IEC 27001.
- Findings require human review. The tool does not apply fixes.

## Planned improvements

- Add native Linux support.
- Extend mapping to Tunisian legislation and independent ISO/IEC 27001 references after source review.
- Add risk scoring that auditors can adjust for business impact.
