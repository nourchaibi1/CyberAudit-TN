# CLI risk assessment and remediation

For the graphical workflow, see [risk scenarios and residual exposure](risk-v1.1.md).

Risk scores are auditor estimates for a [unified assessment](UNIFIED.md). They leave technical results and regulatory review decisions unchanged.

## Decide what to score

| Observation | Register handling |
|---|---|
| FAIL or PARTIAL with an observation | Awaiting score until an auditor supplies both dimensions and a rationale |
| Missing observation, inferred default, conflicting results, ERROR, NOT_ASSESSED, INSUFFICIENT_PERMISSIONS or MANUAL_REVIEW | Evidence review. Obtain better evidence before scoring |
| PASS or NOT_APPLICABLE | Retained in the technical report, excluded from the risk register |
| Exact copy or multiple regulatory links | One entry per reconciled assessment. A conflict group contributes one evidence review |

Risk IDs depend on the session, observation and source hash. Changed inputs can change the IDs. Check possible overlaps between providers manually.

| Confidence | Meaning |
|---|---|
| Observed | A reported value is available |
| Qualified | The result is partial or collection has limitations |
| Limited | Evidence needs review |

The matrix includes provisional and validated scores. An empty cell means no score at that coordinate. Check pending reviews before interpreting zero counts.

## Project method

Agree on a scenario, asset and time horizon with the owner. Record assumptions and controls. Multiply likelihood by impact using integer values from 1 to 5.

| Suggested anchor | Likelihood | Impact |
|---|---|---|
| 1 | Exceptional circumstances | Negligible disruption |
| 2 | Unlikely | Limited local disruption |
| 3 | Plausible | Material interruption of a workflow |
| 4 | Likely | Major service or data consequences |
| 5 | Expected frequently | Severe, sustained business consequences |

| Score | Severity | Suggested remediation window |
|---|---|---|
| 1–4 | Low | 90 days |
| 5–9 | Medium | 30 days |
| 10–16 | High | 7 days |
| 17–25 | Critical | 24–72 hours |

These configurable defaults are planning guidance. The app sets no due date. Filter the matrix by cell, severity or review state. PDFs always cover the full session.

## Reproduce the simulation in PowerShell

Run from the project root in a fresh directory. This example creates four fictional estimates without inspecting the host.

```powershell
$dir = "private/risk-demo-" + [guid]::NewGuid().ToString("N")
$pin = python examples/risk_sample.py $dir
$inputs = @("--scope","$dir/scope.json","--trusted-sha256",$pin,"--native","$dir/native.json","--csv","$dir/audit.csv")
cyberaudit unified build @inputs --output-dir "$dir/base" --lang en
$manifest = "$dir/base-manifest.json"
cyberaudit risk list --manifest $manifest
cyberaudit risk assess --manifest $manifest --decisions "$dir/decisions.json" --output-dir "$dir/review" --lang en
cyberaudit evidence verify --manifest "$dir/review-manifest.json"
Invoke-Item "$dir/review/audit.html"
cyberaudit risk export --manifest $manifest --decisions "$dir/decisions.json" --lang fr --redact --output-dir "$dir/export"
cyberaudit evidence verify --manifest "$dir/export-manifest.json"
```

To include [local sources](SOURCES.md), add `--sources docs/sources` when building the session. Risk commands preserve its mappings.

## Review a real session

Use a trusted manifest containing one session dataset. Keep every listed file in place. Adjust the private paths below.

```powershell
$dir = "private/assessment"
$manifest = "$dir/unified-manifest.json"
cyberaudit evidence verify --manifest $manifest
cyberaudit risk list --manifest $manifest
cyberaudit risk export --manifest $manifest --output-dir "$dir/unscored"
```

Copy eligible IDs from `unscored/register.json` into a UTF-8 decisions file under the manifest directory. Replace all fictional data and omit unknown fields.

```json
{
  "session": "10000000-0000-4000-8000-000000000001",
  "method": {
    "thresholds": [5, 10, 17],
    "hours": [2160, 720, 168, 24, 72]
  },
  "decisions": {
    "R-0123456789AB": {
      "likelihood": 3,
      "impact": 4,
      "rationale": "Fictional annual scenario involving frequent local access and interruption of a shared service.",
      "validation": "provisional",
      "owner": "Example service team",
      "target": "2027-02-15",
      "treatment": "mitigate"
    }
  }
}
```

- The optional method uses three increasing lower bounds for medium, high and critical. Suggested hours are ordered low, medium, high, critical minimum and critical maximum. The last two define a range.
- Both dimensions and nonempty rationale are required for a score. Scores default to `provisional`. Use `validated` only after explicit auditor review. The file records the auditor's assertion. It cannot authenticate the auditor.
- Treatment options are `mitigate`, `accept`, `avoid`, `transfer` and `pending_review` (default). You may record owner, treatment and date before scoring.
- Each decisions file replaces the previous snapshot. Omitted scores revert to unscored. Use a new destination and reconsider validation after any change.

```powershell
cyberaudit risk assess --manifest $manifest --decisions "$dir/decisions.json" --output-dir "$dir/reviewed" --lang fr
cyberaudit evidence verify --manifest "$dir/reviewed-manifest.json"
cyberaudit risk assess --manifest $manifest --decisions "$dir/decisions.json" --output-dir "$dir/masked" --redact
cyberaudit evidence verify --manifest "$dir/masked-manifest.json"
```

## Outputs and limits

- `risk assess` writes the offline dashboard, both PDFs and the JSON and CSV registers. `risk export` writes only the registers. CSV guards against spreadsheet formulas.
- Keep decisions and outputs below the original manifest parent. Verify each new manifest. Start each review from the original unified manifest.
- Strict masking suppresses free text, owners and dates. Scores, IDs, treatment, timestamps and hashes may still identify a session.
- Confirm suggested actions against effective policy. Record fresh evidence after authorized changes. Nothing is remediated automatically.
- To test a simulated dashboard in Edge with Playwright, run `python tools/check_risk.py "$dir/review"`.
