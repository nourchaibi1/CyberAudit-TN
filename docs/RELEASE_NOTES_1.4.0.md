# CyberAudit-TN 1.4.0

## Changes

- Reordered the guided audit so findings are mapped before control review.
- Added a searchable mapping table with framework, source, status, evidence, mapping type and category filters. Details keep technical identifiers out of the table and show source references, rationale and limits.
- Added conservative local questionnaire suggestions, shared evidence across frameworks, import validation, CSV and JSON templates, and local policy or procedure excerpts.
- Added grouped review with a control-by-control proposal and explicit confirmation. Framework decisions remain separate.
- Added risk suggestions from reviewed findings. Scores remain blank when required auditor inputs are missing.
- Expanded HTML, PDF, JSON and CSV exports with evidence status, pending decisions, limits and workflow progress.
- Preserved all 98 approved mapping relationships. Kept the app local, offline and read-only.

## Validation

- 605 pytest tests passed: all 590 original regression tests and 15 v1.4 tests.
- Combined statement and branch coverage: 95.91%.
- Ruff lint and formatting, MyPy (58 source files), dependency check and JavaScript syntax checks passed.
- The seven-step simulated guided audit passed in English and French at desktop and mobile widths. Mapping, questionnaire, grouped-review and report previews are captured in `docs/images/`.
- All 32 pages of each English and French PDF report were rendered and visually inspected. The bilingual desktop and mobile GUI smoke checks passed. Evidence integrity, privacy and redaction regression checks passed.

The test run emitted one upstream Starlette deprecation warning about `httpx` in `TestClient`.

## Limits

The GUI review used simulated local data. No live host was assessed. The stored simulated audit still has risk records with missing threat, business impact and likelihood inputs; those records remain pending rather than receiving unsupported scores.

Mapping identifies possible evidence only. An auditor must review evidence, verify scope, make framework decisions, assess business context and validate risk treatment. The product does not establish compliance or certification.
