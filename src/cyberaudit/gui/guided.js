"use strict";
const guideNames = () =>
  t(
    [
      "Audit scope",
      "Collect evidence",
      "Map findings",
      "Review controls",
      "Assess risks",
      "Plan actions",
      "Generate report",
    ],
    [
      "Périmètre",
      "Collecter les preuves",
      "Mapper les constats",
      "Revoir les contrôles",
      "Évaluer les risques",
      "Planifier les actions",
      "Générer le rapport",
    ],
  );
const frameworkNames = {
  ancs: "ANCS v3.1",
  iso: "ISO/IEC 27002:2022",
  nist: "NIST CSF 2.0",
};
const guideKinds = () => ({
  audit: "Windows",
  local: t("Local network", "Réseau local"),
  csv: "HardeningKitty CSV",
  nmap: "Nmap XML",
  attachment: t("Documents", "Documents"),
});
const guideStatus = (k) =>
  ({
    pending: t("Pending", "En attente"),
    done: t("Complete", "Terminé"),
    skipped: t("Skipped", "Exclu"),
  })[k];
function guideBoard() {
  const list = state.audits,
    done = list.filter((x) => x.complete).length;
  const active = a?.guide ? a : list.find((o) => o.step && !o.complete);
  return box(
    t("Active audits", "Audits actifs") + " · " + (list.length - done),
    '<div class="between"><span>' +
      t("Completed audits", "Audits terminés") +
      " · " +
      done +
      "</span>" +
      (active
        ? btn(
            (active === a && state.guided.complete
              ? t("Review audit", "Consulter l’audit")
              : t("Resume audit", "Reprendre l’audit")) +
              " · " +
              active.info.organization,
            "guide:open:" + active.id,
          )
        : "") +
      "</div>" +
      (a?.guide ? guideSummary() : ""),
  );
}
function guideSummary(final = false) {
  const s = state.guided,
    g = a.guide || { step: 1 };
  const closed = s.states.filter((k) => k !== "pending").length;
  return (
    '<div class="stack"><div class="between"><b>' +
    (final
      ? t("Audit summary", "Synthèse de l’audit")
      : g.step + " · " + guideNames()[g.step - 1]) +
    "</b><span>" +
    t("Steps resolved", "Étapes traitées") +
    " " +
    closed +
    '/7</span></div><progress max="7" value="' +
    closed +
    '"></progress><div class="row">' +
    [
      t("Pending controls", "Contrôles en attente") +
        " · " +
        (s.states[2] === "skipped"
          ? 0
          : Object.values(s.decisions).filter((v) => !v).length),
      t("Risks to validate", "Risques à valider") + " · " + s.risks.length,
      t("Actions pending", "Actions en attente") + " · " + s.actions.length,
      t("Missing evidence", "Preuves manquantes") +
        " · " +
        (s.states[1] === "skipped" ? 0 : s.missing.length),
      t("Verify evidence", "Vérifier les preuves") + " · " + s.damaged,
    ]
      .map((v) => "<small>" + v + "</small>")
      .join("") +
    "</div></div>"
  );
}
function guidePicker() {
  return box(
    t("Choose an audit", "Choisir un audit"),
    '<div class="row">' +
      newButton() +
      state.audits
        .map((o) =>
          btn(
            o.info.organization +
              " · " +
              o.info.asset +
              " · " +
              (o.complete
                ? guideStatus("done")
                : guideNames()[(o.step || 1) - 1]),
            "guide:open:" + o.id,
          ),
        )
        .join("") +
      "</div>",
  );
}
function guideScope() {
  const s = a.guide?.draft || a.guide?.scope,
    i = a.info;
  const choices = (names, selected) =>
    Object.entries(names)
      .map(([k, v]) => check(k, v, selected?.includes(k)))
      .join("");
  return (
    '<div class="between"><b>' +
    esc(i.organization + " · " + i.asset + " · " + i.auditor) +
    "</b>" +
    newButton() +
    "</div><p>" +
    esc(i.scope) +
    '</p><form class="stack" data-action="guideScope"><b>' +
    t("Frameworks", "Référentiels") +
    '</b><div class="row">' +
    choices(frameworkNames, s?.frameworks) +
    '</div><div class="form">' +
    field(
      "controls",
      t("Control IDs · blank for all", "Contrôles · vide pour tous"),
      'placeholder="5.9, 5.18"',
      s?.controls.join(", "),
    ) +
    field(
      "outcomes",
      t("NIST IDs · blank for all", "Références NIST · vide pour toutes"),
      'placeholder="ID.AM-01"',
      s?.outcomes.join(", "),
    ) +
    "</div><b>" +
    t("Required evidence", "Preuves requises") +
    '</b><div class="row">' +
    choices(guideKinds(), s?.required) +
    "</div>" +
    check(
      "confirmed",
      t(
        "I confirm this authorized scope.",
        "Je confirme ce périmètre autorisé.",
      ),
      !!s?.confirmed,
    ) +
    '<button class="primary">' +
    t("Confirm scope · Next", "Confirmer le périmètre · Suivant") +
    "</button></form>"
  );
}
function guideModules(ids) {
  return (
    '<div class="row">' +
    ids.map((n) => btn(titles()[n], "page:" + n)).join("") +
    "</div>"
  );
}
function guideControls() {
  return guideModules([8]) + questionnaireView();
}
function guideMappings() {
  const controls = state.catalog.assessment.controls;
  const findings = state.guided.findings || a.rows;
  const seen = new Set();
  const rows = [];
  let mappedCount = 0;
  const sourceName = (value) => value === "native" ? "Windows" : value === "csv" || value === "hardeningkitty" ? "HardeningKitty" : value;
  const routeKeys = Object.entries(state.guided.links).filter(([key]) => key.startsWith("nist:"));
  for (const row of findings) {
    const key = [row.provider, row.control, row.status, row.observed].join("|");
    if (seen.has(key)) continue;
    seen.add(key);
    const related = controls.flatMap(control => control.links
      .filter(link => link.source === row.control && link.approvedReferences)
      .map(link => ({control, link})));
    const ancs = [...new Set(related.map(item => item.link.approvedReferences.ancs).filter(Boolean))];
    const iso = [...new Set(related.map(item => item.link.approvedReferences.iso).filter(Boolean))];
    const fileKey = row.provider === "native" ? a.native : a.csv;
    const nistCandidate = (row.provider === "native" ? "native/" : "csv/") + fileKey;
    const nist = routeKeys.filter(([, files]) => files.includes(nistCandidate)).map(([route]) => route.slice(5));
    const mappingTypes = [...new Set(related.map(item => item.link.condition ? "conditional" : item.link.relevance))];
    const evidenceOk = !!fileKey && a.integrity[fileKey] === "ok";
    const frameworks = [...(ancs.length ? ["ancs"] : []), ...(iso.length ? ["iso"] : []), ...(nist.length ? ["nist"] : [])];
    if (frameworks.length) mappedCount++;
    const primary = related[0]?.control;
    const status = row.status;
    const name = primary?.summary[+fr] || row.name || t("Technical observation", "Observation technique");
    const detail = `<details><summary>${t("View", "Voir")}</summary>
      <p><b>${t("Original observation", "Observation originale")}</b> \u00b7 ${esc(safeFinding(row.observed))}</p>
      <p><b>${t("Expected configuration", "Configuration attendue")}</b> \u00b7 ${esc(primary?.expected[+fr] || "\u2014")}</p>
      <p><b>${t("Technical status", "\u00c9tat technique")}</b> \u00b7 ${esc(status)} \u00b7 ${esc(row.collected || "\u2014")}</p>
      <p><b>${t("Evidence source and integrity", "Source et int\u00e9grit\u00e9 des preuves")}</b> \u00b7 ${sourceName(row.provider)} \u00b7 ${evidenceOk ? t("Verified", "V\u00e9rifi\u00e9e") : t("Needs verification", "\u00c0 v\u00e9rifier")}</p>
      ${primary ? `<p><b>${t("Source document references", "R\u00e9f\u00e9rences des documents sources")}</b> \u00b7 ANCS v3.1 p. ${primary.ancs} \u00b7 ISO/IEC 27002:2022 p. ${primary.iso}</p>` : ""}
      ${related.map(({control, link}) => `<p><b>${esc(control.summary[+fr])}</b> \u00b7 ${esc(link.approvedReferences.ancs || "")} ${esc(link.approvedReferences.iso || "")}<br>${esc((link.isoReason && link.approvedReferences.iso ? link.isoReason : link.reason)[+fr])}<br><small>${esc(link.limit[+fr])}${link.condition ? " \u00b7 " + esc(link.condition[+fr]) : ""}</small></p>`).join("")}
      ${nist.map(ref => `<p><b>NIST CSF \u00b7 ${esc(ref)}</b> \u00b7 ${esc(state.csf.core[ref]?.explanation?.[+fr] || "")}</p>`).join("")}
      <p><b>${t("Additional evidence", "\u00c9l\u00e9ments compl\u00e9mentaires")}</b> \u00b7 ${related.some(item => item.link.condition) ? t("Corroborate conditional mappings before relying on them.", "Corroborer les correspondances conditionnelles avant de les utiliser.") : t("Confirm organizational scope and implementation with the auditor.", "Confirmer le p\u00e9rim\u00e8tre organisationnel et la mise en \u0153uvre avec l\u2019auditeur.")}</p>
      </details>`;
    rows.push(`<tr data-status="${esc(status)}" data-framework="${frameworks.join(",")}" data-source="${esc(row.provider)}" data-availability="${evidenceOk ? "verified" : "missing"}" data-mapping="${mappingTypes.join(",")}" data-category="${primary?.ref[0] || ""}"><td>${esc(name)}</td><td>${esc(sourceName(row.provider))}</td><td><span class="badge ${esc(status)}">${esc(status)}</span></td><td>${esc(ancs.join(", ") || "\u2014")}</td><td>${esc(iso.join(", ") || "\u2014")}</td><td>${esc(nist.join(", ") || "\u2014")}</td><td>${detail}</td></tr>`);
  }
  const missing = [];
  for (const control of controls) for (const link of control.links) {
    if (!link.approvedReferences || a.availableSources.includes(link.source)) continue;
    const source = link.source === "nmap" ? "Nmap XML" : link.source === "local" ? t("Local snapshot", "Relev\u00e9 local") : link.source === "owner" ? t("Owner input", "Saisie du responsable") : link.source === "criticality" ? t("Asset criticality", "Criticit\u00e9 de l\u2019actif") : /^\d+$/.test(link.source) ? "HardeningKitty" : "Windows";
    missing.push(`${link.approvedReferences.ancs || link.approvedReferences.iso} \u00b7 ${control.summary[+fr]} \u00b7 ${source}`);
  }
  const categories = Object.entries(state.catalog.assessment.categories).map(([key, labels]) => [key, labels[+fr]]);
  const sources = [...new Set(findings.map(row => row.provider))].map(value => [value, sourceName(value)]);
  const approved = controls.flatMap(control => control.links.filter(link => link.approvedReferences));
  const relationshipCount = approved.reduce((count, link) => count + 1 + Object.keys(link.approvedReferences).length, 0);
  const dashboard = `<div class="four">${metric(4,t("Findings","Constats"),rows.length,t("Distinct technical observations","Observations techniques distinctes"))}${metric(6,t("Mapped findings","Constats li\u00e9s"),mappedCount,t("With approved references","Avec r\u00e9f\u00e9rences approuv\u00e9es"),"blue")}${metric(5,t("Needs attention","\u00c0 examiner"),findings.filter(row => row.status !== "PASS").length,t("Fail or partial","\u00c9chec ou partiel"),"amber")}${metric(8,t("Missing evidence","Preuves manquantes"),missing.length,t("Unavailable mapping sources","Sources indisponibles"))}</div>
    <p class="subtle">${relationshipCount} ${t("approved mapping relationships", "relations de correspondance approuv\u00e9es")} \u00b7 ${approved.length} ${t("source-control pairs", "paires source-contr\u00f4le")} \u00b7 ${new Set(approved.map(link => link.ref)).size} ${t("distinct controls", "contr\u00f4les distincts")} \u00b7 ${approved.filter(link => link.condition).length} ${t("conditional", "conditionnelles")}</p>
    <div class="row mapFilters">${select("mapFramework",t("Framework","R\u00e9f\u00e9rentiel"),[["",t("All frameworks","Tous les r\u00e9f\u00e9rentiels")],["ancs","ANCS"],["iso","ISO 27002"],["nist","NIST CSF"]])}${select("mapSource",t("Evidence source","Source de preuve"),[["",t("All sources","Toutes les sources")],...sources])}${select("mapAvailability",t("Evidence availability","Disponibilit\u00e9 des preuves"),[["",t("All evidence","Toutes les preuves")],["verified",t("Verified","V\u00e9rifi\u00e9es")],["missing",t("Missing or damaged","Manquantes ou alt\u00e9r\u00e9es")]])}${select("mapType",t("Mapping type","Type de correspondance"),[["",t("All mapping types","Tous les types")],["direct",t("Direct","Directe")],["supporting",t("Supporting","\u00c0 l\u2019appui")],["conditional",t("Conditional","Conditionnelle")]])}${select("mapCategory",t("Control category","Cat\u00e9gorie de contr\u00f4le"),[["",t("All categories","Toutes les cat\u00e9gories")],...categories])}${select("mapStatus",t("Technical status","\u00c9tat technique"),[["",t("All statuses","Tous les \u00e9tats")],["PASS","Pass"],["FAIL","Fail"],["PARTIAL","Partial"]])}<label>${t("Search findings","Rechercher les constats")} <input id="mapSearch" type="search"></label></div>
    <div class="scroll" tabindex="0"><table><thead><tr>${[t("Finding","Constat"),t("Source","Source"),t("Status","\u00c9tat"),"ANCS","ISO 27002","NIST CSF",t("Details","D\u00e9tails")].map((label,index)=>`<th><button type="button" class="mini" data-sort="${index}">${label} \u2195</button></th>`).join("")}</tr></thead><tbody>${rows.join("") || `<tr><td colspan="7">${t("No technical findings yet", "Aucun constat technique")}</td></tr>`}</tbody></table></div><div class="pager between" hidden></div>
    <details><summary>${t("Missing or insufficient evidence", "Preuves manquantes ou insuffisantes")} \u00b7 ${missing.length}</summary>${missing.length ? `<ul>${missing.map(item => `<li>${esc(item)}</li>`).join("")}</ul>` : hint(t("No mapped evidence sources are currently missing.", "Aucune source de preuve li\u00e9e ne manque actuellement."))}</details>`;
  return guideModules([4, 8]) + dashboard + hint(t("Mapping shows possible evidence only. Review conditions and limits.", "La correspondance indique uniquement des preuves possibles. V\u00e9rifiez les conditions et les limites.")) + ((rows.length || missing.length) ? btn(t("Confirm review", "Confirmer la revue"), "guide:reviewed", "primary") : hint(t("No matching evidence", "Aucune preuve correspondante")));
}

function safeFinding(value) {
  return String(value)
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g, "[IP]")
    .replace(/\b(?:[a-f0-9]{1,4}:){2,7}[a-f0-9]{0,4}\b/gi, "[IP]")
    .replace(/\b(?:hostname|computer[ _-]?name|device[ _-]?name|host)\s*[:=]\s*[\w.-]+/gi, "[host redacted]")
    .replace(/\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\s;,]+/gi, "[technical identifier]");
}
function guideRecommendation(r) {
  const life = a.drafts[r.id]?.lifecycle || {};
  return (
    r.action ||
    Object.values(a.answers || {}).find(
      (x) => x.risk === r.id && x.recommendation,
    )?.recommendation ||
    (life.weakness
      ? t("Address and retest · ", "Corriger et vérifier · ") + life.weakness
      : t(
          "Select a treatment and document how to verify it.",
          "Choisir un traitement et préciser la vérification.",
        ))
  );
}
function reviewedRiskSuggestions() {
  return a.riskSuggestions || [];
}
function guideRisks(actions) {
  const rows = a.risks
    .filter((r) => r.validation !== "evidence")
    .sort(
      (x, y) =>
        (y.validation === "validated" ? y.score : 0) -
        (x.validation === "validated" ? x.score : 0),
    );
  return (
    guideModules(actions ? [7, 6] : [5, 6]) +
    (actions ? "" : btn(t("New scenario", "Nouveau scénario"), "scenario")) +
    (actions?"":reviewedRiskSuggestions().map(item=>`<div class="guideItem"><b>${esc(item.title)} · ${esc([...new Set(item.frameworks)].join(", ").toUpperCase())}</b><p>${t("Reviewed control gap", "Écart de contrôle examiné")} · ${esc([...new Set(item.statuses)].join(", "))}</p><small>${t("Known evidence", "Preuves connues")} · ${item.evidence.length} · ${t("Likelihood, impact, threat and business consequences still need auditor input.", "La vraisemblance, l’impact, la menace et les conséquences métier exigent encore une saisie de l’auditeur.")}</small>${item.recommendation?`<p>${esc(item.recommendation)}</p>`:""}${btn(t("Prepare risk draft","Préparer le brouillon de risque"),"guide:risk:"+item.ref,"mini")}</div>`).join("")) +
    rows
      .map((r) => {
        const life = a.drafts[r.id]?.lifecycle || {},
          s = a.suggestions?.[r.id];
        const text = actions
          ? life.plan || guideRecommendation(r)
          : s
            ? s.score
              ? t("Suggested risk · ", "Risque suggéré · ") +
                s.likelihood +
                " × " +
                s.impact +
                " = " +
                s.score +
                " · " +
                s.rule
              : t("Missing inputs", "Informations manquantes") +
                " · " +
                s.missing.length
            : r.rationale;
        return (
          '<div class="guideItem"><div class="between"><b>' +
          esc(r.finding) +
          "</b>" +
          btn(
            (r.score || "—") + " · " + L(r.validation),
            (actions ? "guide:plan:" : "edit:") + r.id,
          ) +
          "</div><small>" +
          esc(text) +
          "</small></div>"
        );
      })
      .join("")
  );
}
function guideBody(n) {
  const s = state.guided;
  switch (n) {
    case 1:
      return guideScope();
    case 2:
      return (
        (s.damaged
          ? hint(
              t("Verify evidence", "Vérifier les preuves") + " · " + s.damaged,
              true,
            )
          : "") +
        a.guide.scope.required
          .map(
            (k) =>
              '<div class="between">' +
              guideKinds()[k] +
              "<b>" +
              guideStatus(s.missing.includes(k) ? "pending" : "done") +
              "</b></div>",
          )
          .join("") +
        guideModules([2, 11, 3, 12, 8])
      );
    case 3:
      return guideMappings();
    case 4:
      return guideControls();
    case 5:
    case 6:
      return guideRisks(n === 6);
    case 7:
      return (
        guideSummary(true) +
        '<div class="guideCounts">' +
        [
          [t("Assets", "Actifs"), Object.keys(a.assets || {}).length],
          [
            t("Evidence files", "Preuves"),
            a.files.filter(
              (f) =>
                ["audit", "attachment", "local", "csv", "nmap"].includes(
                  f.kind,
                ) && a.integrity[f.key] === "ok",
            ).length,
          ],
          [
            t("Reviewed", "Examinés"),
            Object.values(s.decisions).filter(Boolean).length +
              " / " +
              Object.keys(s.decisions).length,
          ],
          [
            t("Validated risks", "Risques validés"),
            a.risks.filter((r) => r.validation === "validated").length,
          ],
        ]
          .map(
            ([name, value]) =>
              "<div><small>" + name + "</small><b>" + value + "</b></div>",
          )
          .join("") +
        "</div>" +
        (s.states.slice(0, 6).includes("pending")
          ? hint(
              t(
                "Incomplete audit. Reports include open steps.",
                "Audit incomplet. Le rapport indique les étapes en attente.",
              ),
              true,
            )
          : "") +
        guideModules([8, 9])
      );
  }
}
function guideHelp(n) {
  const notes = [
    t(
      "Use commas between IDs. Blank fields include every reference in the selected frameworks. Confirm changes before continuing.",
      "Séparez les références par des virgules. Un champ vide inclut toutes les références du référentiel choisi. Confirmez les modifications avant de continuer.",
    ),
    t(
      "Use authorized originals only. Return here after each collection. Imports never start scanners.",
      "Utilisez uniquement les originaux autorisés. Revenez ici après chaque collecte. Les imports ne lancent aucun scanner.",
    ),
    t(
      "One question can serve two frameworks. Check suggested evidence and finalize each decision separately.",
      "Une question peut servir deux référentiels. Vérifiez les preuves et finalisez chaque décision séparément.",
    ),
    t(
      "Expand each reference to check its scope and limits. Review conditional evidence before confirming.",
      "Ouvrez chaque référence et vérifiez ses limites et ses conditions avant de confirmer.",
    ),
    t(
      "Open a risk to review inputs and suggestions. Confirm both ratings and the rationale before validation.",
      "Ouvrez le risque et vérifiez les suggestions. Confirmez les deux notes et la justification avant validation.",
    ),
    t(
      "Review the proposed plan. Set an owner, date and treatment. Record the approval and next review.",
      "Vérifiez le plan proposé. Précisez le responsable, l’échéance et le traitement. Enregistrez la décision et la prochaine revue.",
    ),
    t(
      "Select report modules and redaction in Reports. A new export is needed after edits.",
      "Choisissez les modules et le masquage dans Rapports. Exportez à nouveau après modification.",
    ),
  ];
  return (
    "<details><summary>" +
    t("Help", "Aide") +
    "</summary><p>" +
    notes[n === 3 ? 3 : n === 4 ? 2 : n - 1] +
    "</p></details>"
  );
}
function guidePage() {
  if (!a) return guidePicker();
  const uiToSaved = [1, 2, 4, 3, 5, 6, 7];
  const savedToUi = (step) => uiToSaved.indexOf(step) + 1;
  const g = a.guide || { step: 1 },
    n = savedToUi(g.step),
    s = state.guided,
    states = [s.states[0], s.states[1], s.states[3], s.states[2], ...s.states.slice(4)],
    names = guideNames();
  const rail = names
    .map(
      (name, i) =>
        '<button type="button" data-do="guide:step:' +
        (i + 1) +
        '" ' +
        (!g.scope && i ? "disabled" : "") +
        (i + 1 === n ? ' aria-current="step"' : "") +
        "><b>" +
        (i + 1) +
        " · " +
        name +
        "</b><small>" +
        guideStatus(states[i]) +
        "</small></button>",
    )
    .join("");
  const savedStep = uiToSaved[n - 1];
  const skip = states[n - 1] === "skipped" ? g.skipped?.[savedStep] : null;
  const canSkip =
    states[n - 1] !== "done" &&
    n > 1 &&
    n < 7 &&
    !(n >= 5 && a.risks.some((r) => r.validation !== "evidence")) &&
    !(n === 2 && s.damaged);
  return (
    '<div class="guideRail">' +
    rail +
    "</div>" +
    box(
      n + " · " + names[n - 1],
      guideHelp(n) +
        (skip ? hint(esc(skip)) : guideBody(n)) +
        '<div class="between guideNav"><div class="row">' +
        (n > 1 ? btn(t("Back", "Retour"), "guide:step:" + (n - 1)) : "") +
        btn(
          t("Save and exit", "Enregistrer et quitter"),
          "guide:exit",
          "flat",
        ) +
        (canSkip
          ? btn(
              skip ? t("Reopen", "Rouvrir") : t("Skip", "Exclure"),
              skip ? "guide:undo" : "guide:skip",
              "flat",
            )
          : "") +
        "</div>" +
        (n > 1 && n < 7 && g.scope
          ? btn(t("Next", "Suivant"), "guide:step:" + (n + 1), "primary")
          : "") +
        "</div>",
    ) +
    "<details><summary>" +
    t("Change audit", "Changer d’audit") +
    "</summary>" +
    guidePicker() +
    "</details>"
  );
}
async function guideClick(action) {
  const [, cmd, value, ref] = action.split(":"),
    step = a?.guide?.step || 1;
  if (cmd === "plan") {
    const risk = a.risks.find((r) => r.id === value);
    edit(value);
    const f = $("#modal").elements;
    $("#treatment").open = true;
    if (!f.life_plan.value)
      f.life_plan.value = guideRecommendation(risk).slice(0, 400);
    return;
  }
  if (cmd === "risk") return prepareRiskFromControl(value);
  if (cmd === "review")
    return value === "nist" ? csEdit(ref) : openQuestion(ref, value);
  if (cmd === "skip")
    return modal(
      t("Skip step", "Exclure cette étape"),
      area(
        "reason",
        t(
          "Why is this inapplicable?",
          "Pourquoi cette étape est-elle sans objet ?",
        ),
      ),
      "guideSkip",
      t("Save", "Enregistrer"),
    );
  if (cmd === "open") await api("open", {}, value);
  if (cmd === "step") await api("guide", { step: [1, 2, 4, 3, 5, 6, 7][+value - 1] });
  if (cmd === "reviewed") await api("guide", { step, reviewed: true });
  if (cmd === "undo") await api("guide", { step, skip: "" });
  if (cmd === "exit" && step === 1) {
    const form = $('[data-action="guideScope"]'),
      obj = Object.fromEntries(new FormData(form));
    const draft = guideChoices(obj);
    if (
      !a.guide?.scope ||
      !obj.confirmed ||
      Object.keys(draft).some(
        (k) => JSON.stringify(draft[k]) !== JSON.stringify(a.guide.scope[k]),
      )
    )
      await api("guide", { step: 1, draft });
  }
  draw(cmd === "exit" ? 0 : 15);
  window.scrollTo(0, 0);
}
function guideChoices(obj) {
  const split = (k) => [
    ...new Set(obj[k].trim().toUpperCase().split(/[, ]+/).filter(Boolean)),
  ];
  const controls = split("controls"),
    outcomes = split("outcomes");
  if (
    controls.some(
      (ref) => !state.catalog.assessment.controls.some((c) => c.ref === ref),
    ) ||
    outcomes.some((ref) => !Object.hasOwn(state.csf.core, ref))
  )
    throw Error(
      t(
        "Check the control and outcome IDs.",
        "Vérifiez les références des contrôles et résultats.",
      ),
    );
  return {
    frameworks: Object.keys(frameworkNames).filter((k) => obj[k]),
    required: Object.keys(guideKinds()).filter((k) => obj[k]),
    controls,
    outcomes,
  };
}
async function guideSubmit(form, obj) {
  if (form.dataset.action === "guideSkip") {
    if (!obj.reason.trim())
      throw Error(t("Enter a reason.", "Indiquez un motif."));
    await api("guide", { step: a.guide.step, skip: obj.reason.trim() });
    $("dialog").close();
  } else {
    const scope = { confirmed: !!obj.confirmed, ...guideChoices(obj) };
    if (!scope.confirmed || !scope.frameworks.length || !scope.required.length)
      throw Error(
        t(
          "Select frameworks and evidence, then confirm scope.",
          "Choisissez les référentiels et preuves, puis confirmez le périmètre.",
        ),
      );
    await api("guide", { step: 2, scope });
  }
  draw(15);
}
