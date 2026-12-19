# CyberAudit TN

Independent IT audit portfolio project for Tunisia. Phase 1 provides local runtime diagnostics and initial data contracts. It makes no security or compliance determination and has no Deloitte affiliation.

## Install from source

Use Python 3.11+ in the repository root. Create a virtual environment with `python -m venv .venv` and activate it with `.\.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` on Linux.

```sh
python -m pip install -c constraints-dev.txt -e ".[dev]"
cyberaudit --help
cyberaudit --version
cyberaudit doctor
```

For runtime dependencies alone use `python -m pip install -c constraints-dev.txt -e .`. The constraints file pins direct dependencies. Transitive versions may vary.

## Interpret doctor

The table displays OS family, release, machine architecture, Python version and the result of starting the current interpreter in isolated mode with site initialization disabled. Exit 0 means Windows or Linux was detected and the interpreter returned success. Exit 1 indicates an unsupported family or failed diagnostic. Invalid CLI usage exits 2.

For MISSING, verify the virtual environment installation. For INSUFFICIENT_PERMISSIONS, consult the machine owner. For TIMEOUT or ERROR, check the interpreter locally. No elevation is attempted. The command writes no audit files and sends no results.

## Runtime results

```sh
cyberaudit checks list
cyberaudit scan --local
cyberaudit scan --local --output audit.json
```

These commands cover OS family and interpreter compatibility only. Security controls remain NOT_ASSESSED. FAIL indicates an unsupported platform or an older interpreter. Missing Python returns NOT_ASSESSED, denied execution returns INSUFFICIENT_PERMISSIONS and timeouts or unexpected responses return ERROR. Any nonpass or export failure exits 1.

Use a new filename in the current directory with letters, numbers, underscores or hyphens and a .json extension. Choose a private folder. Windows inherits directory permissions and POSIX creation requests mode 0600. Export includes session metadata, OS release, architecture, Python version and statuses. Raw command output is discarded.

## Auditor questionnaires

Run these commands in a private directory. The template command prints questions and creates a new file. Edit the answers before importing.

```sh
cyberaudit review template --system windows --output windows.json
cyberaudit review template --system linux --output linux.json
cyberaudit review import --input windows.json
cyberaudit review import --input linux.json
```

Windows covers Defender, firewall profiles, SMBv1, password and lockout policies, local administrators, BitLocker, updates, Remote Desktop and UAC. Linux covers both SSH topics, password policy, firewall, privileged accounts, file permissions, updates, listening services, logging and encryption.

Use your approved baseline. Set each answer to PASS, FAIL, PARTIAL, NOT_APPLICABLE, NOT_ASSESSED, MANUAL_REVIEW, INSUFFICIENT_PERMISSIONS or ERROR. Reserve FAIL for a confirmed deviation. Missing answers remain NOT_ASSESSED.

Templates default to manual and simulated. For an existing authorized review, transcribe its decisions into the matching template and change `source` to `authorized_import`. Set `simulated` to false only for actual reviews. Do not include raw evidence, identifiers or credentials. The importer accepts UTF-8 JSON up to 64 KiB in this schema only. It rejects duplicate keys, unknown topics and extra fields.

Import validates and displays declared results without verifying their origin or saving another copy. Exit 0 means the input was accepted, even when a decision is FAIL. No OS security interfaces or external scanners are invoked. Neither review nor scan establishes compliance.

## Design

- `cli.py` handles Typer dispatch and Rich rendering. Package metadata provides the version.
- `core/platform.py` isolates OS detection. `core/executor.py` accepts a fixed diagnostic with a five-second default timeout and discards stderr.
- `models/__init__.py` groups the small initial Pydantic contracts until their individual modules are needed. Sessions require an explicit simulation flag. Evidence references validate digest syntax only.
- No collectors, regulatory mappings, evidence storage, risk calculations or reports are included.

## Quality checks

```sh
ruff check .
ruff format --check .
mypy src
pytest
```

Pytest measures branch and statement coverage across the package with an 80% minimum. Tests simulate platform and process outcomes. GitHub Actions also exercises the installed CLI on Windows and Ubuntu with Python 3.11 and 3.13. Check actual workflow results before drawing conclusions about compatibility.

See [the roadmap](ROADMAP.md) for validation milestones.
