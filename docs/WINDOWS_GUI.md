# Windows audit workspace

## Open and close

After [installation](../README.md#install-and-launch), double-click `CyberAudit-TN.cmd` or run `cyberaudit gui` in the activated environment.

- The browser opens a private link on `127.0.0.1:8765`. If needed, copy the entire link from the console. The plain address cannot authenticate a new tab.
- Choose another port with `cyberaudit gui --port 8766`. Use `--no-open-browser` for console launch only.
- Switch languages with **EN** or **FR**. Original evidence and notes keep their wording.
- Use **Settings → Stop local application** or press Ctrl+C. Closing the tab leaves the server running.

## Audit workflow

| Page | Action |
|---|---|
| Overview | Follow the highlighted milestone. Check pending scores before interpreting an empty matrix. |
| Audit management | Record organization, asset, auditor and authorization. Simulation disables live checks. Reopen a case to review history. |
| Windows assessment | Select [read-only checks](WINDOWS_CHECKS.md) or import the original native JSON. Resume missing checks after interruption. |
| External integrations | Import the [HardeningKitty Audit CSV](INTEGRATIONS.md) and approved scope JSON. Use the independently trusted [scope digest](UNIFIED.md) to validate the pair. |
| Regulatory mapping | Compare catalog counts with active links. Expand a row for pages, rationale and limitations. A note leaves approval unchanged. |
| Risk assessment | Enter [likelihood, impact and rationale](RISK_ASSESSMENT.md). Drafts can be resumed. A score remains provisional until explicitly validated. |
| Risk register | Filter by matrix cell, severity or review state. Use Reset to restore the full list. |
| Remediation plan | Record treatment, owner, date and progress. Include closure evidence in the notes. Closure leaves the original result unchanged. |
| Evidence management | Attach supporting files, verify integrity and generate a manifest. Copy SHA-256 copies the stored reference hash. |
| Reports | Choose a new folder, sections, formats and disclosure mode. Preview HTML or download the interactive report and PDFs. |
| Settings | Select sources, change language, back up the workspace or restore a snapshot. |

Each completed check saves a new snapshot. A new run retains the earlier files. Replacing paired inputs clears validation and may change risk IDs. Finish collection before scoring.

Tables scroll horizontally and show ten rows per page. Search covers the entire associated table.

## Evidence and disclosure

- Drop one file at a time. TXT, JSON and CSV files accept up to 2 MB each. PDFs accept up to 12 MB.
- Attachments remain separate from assessment results. New imports retain their original name in private metadata. Storage uses generated names.
- Missing or changed originals block download and reporting. A matching hash confirms consistency with the stored reference only.
- **Strict** suppresses sensitive free text. **Targeted** applies detection rules and terms you supply. **Full** retains confidential details. Review every export before sharing.
- HTML and PDF section choices affect detail pages. JSON contains the assessment and register. CSV contains the register.

## Sources

| Setting | Behavior |
|---|---|
| Project | Reads `docs/sources` from the launch directory. Start in a trusted checkout. |
| Personal copies | Import authorized matching PDFs from an open audit. Existing files are protected against replacement. |
| Packaged catalog | Uses draft ANCS mappings without private sources. ISO links require the matching PDF. |

[Source fingerprints](SOURCES.md) and [owner decisions](FRAMEWORKS.md) are separate checks. The standalone desktop review uses the Windows 1.0.0 mapping revision. Paired evidence retains its attested collector version.

## Storage and recovery

Protect `%LOCALAPPDATA%\CyberAudit-TN` with Windows permissions. Keep it outside cloud sync and shared folders. The database and files have no independent encryption. Anyone with the launch link or access to your account may access the workspace.

| Path | Contents |
|---|---|
| `workspace.sqlite3` | Schema version, audit metadata, active file references, drafts, remediation progress, settings and history |
| `files/<audit-id>/originals` | Separate protected evidence snapshots |
| `files/<audit-id>/<folder>` | Unique report packages |
| `sources` | Authorized personal reference PDFs |
| `backups/<id>` | Local audit and settings snapshot with copies of referenced files |

1. Reopen the audit if another tab saved newer changes. SQLite protects committed state. An interrupted operation can leave unreferenced files.
2. Back up before deletion or restore. Backups include audit data, settings and referenced files. Protect licensed PDFs and review ledgers separately.
3. Enter the full backup ID to restore. The app verifies file hashes, restores missing originals and replaces matching audit state and settings. Unrelated audits remain.
4. A changed existing file blocks restore. Preserve it separately for investigation. Incomplete backups cannot be selected.
5. Deletion requires the full audit ID and removes local working files. Backups and exported copies remain.

## Repeat the validation

With Edge installed, use an activated virtual environment in the project folder.

```powershell
python -m pip install -c constraints-dev.txt -e ".[dev,browser]"
python -m pytest -q
ruff check src tests examples tools
ruff format --check src tests examples tools
mypy src
python -m pip check
python tools/check_gui.py
```

The browser check runs a temporary loopback server with fictional inputs. Automated Windows probe tests use mocked results. Neither test performs a live workstation assessment.
