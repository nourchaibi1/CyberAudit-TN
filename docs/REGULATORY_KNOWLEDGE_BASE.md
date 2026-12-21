# ANCS catalog and owner review

The [native catalog](../src/cyberaudit/ancs.json) contains nine ANCS v3.1 subjects and eleven Windows mappings. Identifiers follow the “Réf ISO 27002” column in ANCS. [Additional mappings](FRAMEWORKS.md) use a separate review file.

## Private workspace

Git ignores the `docs/sources/` tree except for the [public decree transcription](SOURCES.md). Keep it in a private workspace. Never force-add its contents or upload them as CI artifacts. Git ignore rules do not encrypt files or prevent access by other users.

| Local directory | Purpose |
| --- | --- |
| `docs/sources/ancs/` | Official agency publications |
| `docs/sources/iso/` | Licensed standards |
| `docs/sources/legal/` | Official Tunisian legal documents |
| `docs/sources/review/` | Private source index, review notes and owner decisions |

Empty directories do not travel with Git. From the project root, recreate them after cloning with this command.

```powershell
New-Item -ItemType Directory -Force -Path docs/sources/ancs,docs/sources/iso,docs/sources/legal,docs/sources/review
```

## Review a revision

Use `docs/sources/review/decisions.json` for native decisions. Only the owner should edit it. The `implementation_approved` array records authorization to implement mappings. The `verification` object records source and mapping decisions. Embedded approvals in the public catalog are rejected.

1. Run `cyberaudit compliance map --input audit.json --sources docs/sources --output mapping.json` from the project root. Use a fresh output filename each time.
2. Compare the reference and mapping with `ancs/ANCS_Referentiel_Audit_v3.1.pdf` under the supplied source folder. The exported `catalog` is the original draft data. The separate `verification` object holds current states and revision digests.
3. For each owner decision, key the private verification object by control reference or mapping ID. Each entry needs `decision` (approve or revoke), `revision` from that entry in the export, `decided_at` as a timestamp with time zone, and a nonempty `note`. Keep notes private. Each key stores the latest decision only.
4. Run the command again. Without the original matching PDF and both approvals the mapping stays draft. A change to the Windows definitions file invalidates all link approvals conservatively.

## Interpretation

- Missing or revoked decisions, a changed revision or a mismatched PDF leave affected entries in draft.
- Count distinct controls and mapping IDs separately. Technical pass rates cannot measure compliance.
- Keep source PDFs, extracts and decisions private. Use independently written ISO notes and follow the [source licences](SOURCES.md).
