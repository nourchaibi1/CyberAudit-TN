# Guided Audit · Audit guidé

[Install and launch](../README.md#install-and-launch), then choose **Start Audit** or **Lancer l’audit**. Use the sidebar to open any module. **Resume audit** returns to your saved step.

## Seven steps

1. **Audit scope.** Select or create an audit. Confirm authorization, frameworks and required evidence. Use commas between reference IDs. Blank lists include all references in the selected frameworks.
2. **Collect evidence.** Reuse verified originals, run authorized read-only Windows checks or save the local configuration. Import authorized HardeningKitty Audit CSV or Nmap XML files. The guide never runs external scanners.
3. **Review controls.** Check the suggested evidence. A shared question can support ANCS and ISO decisions. Finalize each separately. Review NIST outcomes and compare targets where defined.
4. **Map findings.** Review matched references, conditions and limits. The 98 approved relationships identify potential evidence. They cannot establish compliance.
5. **Assess risks.** Review the [inputs and calculation](ASSISTED.md). Supply missing facts. Accept, change or reject a suggestion. Validate the current score with a rationale.
6. **Plan actions.** Review recommendations in order of validated score. Record the treatment, owner, deadline, approval and next review. The software never performs remediation.
7. **Generate report.** Check pending decisions and evidence. Choose modules, language and redaction in Reports. HTML switches languages offline. PDF exports include both languages. Keep the workflow CSV with the other tables.

## Saving and completion

Navigation and submitted changes save locally. Use **Save and exit** to keep unfinished scope choices. The app warns before discarding edits. Save open editors before closing. **Next** leaves unmet requirements pending. Skip an inapplicable step with a reason. Scope, reporting and recorded risks still require review.

Incomplete reports disclose open and skipped steps. Editing the audit can reopen steps and require a fresh export. Completion records workflow progress only. Review the [evidence limits](NIST.md) and [disclosure settings](WINDOWS_GUI.md#evidence-and-disclosure) before sharing.

## Simulated example

The working example uses a fictional lab, one local device, control 5.9 and ID.AM-01. The auditor validates a 4 × 4 outage risk, approves a plan and exports a report. Run the [browser checks](WINDOWS_GUI.md#repeat-the-validation) to repeat it.

| View | English | Français |
|---|---|---|
| Control review | [Desktop](images/guide-controls-en.png) | [Bureau](images/guide-controls-fr.png) |
| Action plan | [Desktop](images/guide-actions-en.png) | [Bureau](images/guide-actions-fr.png) |
| Summary | [Desktop](images/guide-summary-en.png) | [Bureau](images/guide-summary-fr.png) |
| Summary | [Mobile](images/guide-mobile-en.png) | [Mobile](images/guide-mobile-fr.png) |
