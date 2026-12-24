# Windows audit workspace

## Open and close

After [installation](../README.md#install-and-launch), double-click `CyberAudit-TN.cmd` or run `cyberaudit gui` in the activated environment.

- The browser opens a private link on `127.0.0.1:8765`. If needed, copy the entire link from the console. The plain address cannot authenticate a new tab.
- Choose another port with `cyberaudit gui --port 8766`. Use `--no-open-browser` for console launch only.
- Switch languages with **EN** or **FR**. Original evidence and notes keep their wording.
- Use **Settings → Stop local application** or press Ctrl+C. Closing the tab leaves the server running.

## Audit workflow

Choose **Start Audit** or **Guided Audit** for the [seven steps](GUIDED.md). Open a module directly for individual tasks.

| Page | Action |
|---|---|
| Security overview | Follow the highlighted milestone. Check pending scores before interpreting an empty matrix. |
| Audits | Record organization, asset, auditor and authorization. Simulation disables live checks. Reopen a case to review history. |
| Windows assessment | Select [read-only checks](WINDOWS_CHECKS.md) or import the original native JSON. Resume missing checks after interruption. |
| Network assessment | [Review local interfaces](images/gui-network.png) or import an authorized Nmap XML report. The integration never launches a scan. |
| Asset inventory | Review observed hosts, ownership and criticality. A host observation alone cannot establish a vulnerability. |
| Imports | Import the [HardeningKitty Audit CSV](INTEGRATIONS.md) and approved scope JSON. Use the independently trusted [scope digest](UNIFIED.md) to validate the pair. |
| Regulatory mapping | Compare catalog counts with active links. Expand a row for pages, rationale and limitations. A note leaves approval unchanged. |
| Control review | Save [ANCS and ISO 27002 decisions](assessment-v1.1.md) with justification and supporting evidence. |
| NIST CSF 2.0 | [Review profiles](NIST.md), compare outcomes and prioritize gaps. |
| Risk assessment | [Suggest a score](ASSISTED.md) or enter your own. [Define a scenario](images/gui-risk-context-fr.png) and [justify scores](risk-v1.1.md). Scores remain provisional until validated. |
| Risk register | Filter by matrix cell, severity or review state. Use Reset to restore the full list. |
| Remediation plan | Record treatment, owner, date and progress. Include closure evidence in the notes. Closure leaves the original result unchanged. |
| Evidence | Attach supporting files, verify integrity and generate a manifest. Copy SHA-256 copies the stored reference hash. |
| Reports | Choose a new folder, sections, formats and disclosure mode. Preview HTML or download the interactive report and PDFs. |
| Settings | Select sources, change language, back up the workspace or restore a snapshot. |

Each completed check saves a new snapshot. A new run retains the earlier files. Replacing paired inputs clears validation and may change risk IDs. Finish collection before scoring.

Tables scroll horizontally and show ten rows per page. Search covers the entire associated table.

## Evidence and disclosure

- Drop one file at a time. TXT, JSON and CSV files accept up to 2 MB each. PDFs accept up to 12 MB.
- Attachments remain separate from assessment results. New imports retain their original name in private metadata. Storage uses generated names.
- Missing or changed originals block their download. Partial reports flag affected evidence and exclude unsupported final decisions. SHA-256 confirms consistency with the recorded fingerprint only.
- **Strict** suppresses sensitive free text. **Targeted** applies detection rules and terms you supply. **Full** retains confidential details. Review every export before sharing.
- Choose modules in **Reports**. The executive summary includes priorities across modules. Optional ISO 27001 links are off by default. Empty sections indicate missing data.
- Download HTML for offline language switching, search, module filters, matrix filtering and both PDFs. The in-app preview is read-only. Original observations and auditor text retain their language.
- JSON uses stable field names. CSV tables cover selected risks, inventory, technical results, NIST profiles and questionnaire decisions. Evidence identifiers refer to the evidence section. Exports exclude attachments and private reference documents.

## Sources

| Setting | Behavior |
|---|---|
| Project | Reads `docs/sources` from the launch directory. Start in a trusted checkout. |
| Personal copies | Import authorized matching PDFs from an open audit. Existing files are protected against replacement. |
| Packaged catalog | Legacy mappings without source verification remain drafts. Optional ISO 27001 links require the matching PDF. |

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
python tools/check_guided.py outputs/guided13
```

The browser check runs a temporary loopback server with fictional inputs. Automated Windows probe tests use mocked results. Neither test performs a live workstation assessment.
