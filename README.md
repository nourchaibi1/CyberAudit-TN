# CyberAudit-TN

CyberAudit-TN is a cybersecurity and IT audit automation tool designed to simplify security assessments, identify configuration weaknesses and support evidence-based auditing.

It combines automated security checks, regulatory control mapping, evidence integrity verification and interactive reporting to help IT auditors reduce manual work and make informed decisions.

**Version 0.5.0 | 358 passing tests | 99.23% code coverage**

![Windows audit dashboard](docs/images/image.png)

## Features

- 10 automated Windows security checks.
- 9 locally verified ANCS references and 11 technical mappings.
- Interactive HTML dashboard with charts, filters and expandable findings.
- Downloadable French and English PDF reports.
- SHA-256 evidence integrity verification.
- Configurable sensitive information redaction.
- Offline and read-only security assessments.

## Windows Audit Coverage

| Security domain | Current checks |
|---|---|
| Endpoint protection | Microsoft Defender |
| Network security | Windows Firewall, SMBv1, Remote Desktop |
| Identity and access | UAC, password policy, account lockout, local administrators |
| Data protection | BitLocker |
| Patch management | Windows Update |

## Installation

Requirements: Windows, Git and Python 3.11+.

```powershell
git clone https://github.com/nourchaibi1/CyberAudit-TN.git
cd CyberAudit-TN
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -c constraints-dev.txt -e .
```

## Quick Start

### Run a security audit

```powershell
cyberaudit scan --local --native --output audit.json
```

### Map findings to ANCS controls

```powershell
cyberaudit compliance map --input audit.json --output mapping.json
```

### Generate HTML and PDF reports

```powershell
cyberaudit report --input mapping.json --audit-input audit.json --format all --lang en --output-dir reports --redact
```

### Open the interactive dashboard

```powershell
Invoke-Item .\reports\audit-en.html
```

## Technologies

- **Audit engine:** Python, PowerShell
- **CLI:** Typer, Rich
- **Data validation:** Pydantic
- **Reporting:** Jinja2, ReportLab, HTML, CSS, JavaScript
- **Evidence integrity:** SHA-256
- **Quality assurance:** Pytest, Ruff, Mypy, GitHub Actions

## Roadmap

CyberAudit-TN aims to evolve into a modular IT audit automation platform with broader security assessment coverage.

- ISO/IEC 27001:2022 regulatory control mapping.
- Expanded Windows auditing covering authentication, privileges, encryption, backups, network security, event logging, patch management, application security and system hardening.
- Integration with Microsoft Security Compliance Toolkit, Policy Analyzer and CIS assessment tools.
- Risk assessment and remediation prioritization.
- Unified one-command audit workflow.
- Native Linux security assessments.
- Future network, cloud and multi-system auditing.

## Security and Limitations

CyberAudit-TN is designed for authorized defensive auditing. It performs read-only assessments without automatic privilege escalation or system modifications.

Regulatory mappings support human auditors and do not establish official compliance or certification. New installations display draft mappings until source verification is completed.

Evidence hashing requires a trusted reference digest, and redaction does not guarantee complete anonymity.

## Author

**Nwira**

Independent cybersecurity and IT audit engineering project.