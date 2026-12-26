"use strict";
const $ = (q) => document.querySelector(q),
  all = (q) => [...document.querySelectorAll(q)];
const token =
  location.hash.slice(1) || sessionStorage.getItem("workspace") || "";
sessionStorage.setItem("workspace", token);
history.replaceState(null, "", "/");
let state,
  a,
  fr = false,
  page = 0,
  framework = "ANCS",
  level = "",
  cell = "",
  timer,
  running = false;
const t = (en, alt) => (fr ? alt : en);
const esc = (x) =>
  String(x ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const paths = [
  "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  "M3 6h7l2 2h9v12H3zM3 10h18",
  "M3 4h18v13H3zM8 21h8M12 17v4M7 10l3 3 6-6",
  "M7 2v5m10-5v5M4 7h16v4a8 8 0 01-16 0zM12 19v3",
  "M3 4l6-2 6 2 6-2v18l-6 2-6-2-6 2zM9 2v18M15 4v18",
  "M12 3L2 21h20L12 3zM12 9v5m0 3v.1",
  "M4 4h16v16H4zM4 10h16M4 15h16M10 4v16",
  "M4 6l2 2 3-4M12 6h8M4 13l2 2 3-4M12 13h8M4 20l2 2 3-4M12 20h8",
  "M4 6a8 3 0 1016 0 8 3 0 10-16 0M4 6v12a8 3 0 0016 0V6M4 12a8 3 0 0016 0",
  "M5 3h10l4 4v14H5zM14 3v5h5M9 12h6M9 16h6",
  "M4 6h16M4 12h16M4 18h16M9 4v4M15 10v4M8 16v4",
  "M12 2l9 4v5c0 5-4 9-9 11-5-2-9-6-9-11V6zM8 12l3 3 5-6",
  "M5 12h14M12 5v14",
  "M9 5l7 7-7 7",
  "M4 12l5 5 11-11",
  "M3 6h18M3 12h18M3 18h18",
  "M12 3v13M6 10l6 6 6-6M3 17v4h18v-4",
  "M12 16V3M6 9l6-6 6 6M3 17v4h18v-4",
  "M5 5l14 14M5 19L19 5",
  "M12 2v10M6 5a9 9 0 1012 0",
  "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
  "M3 4h18v6H3zM3 14h18v6H3zM7 7h1M7 17h1",
];
const icon = (i) =>
  `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[i]}"/></svg>`;
const titles = () =>
  t(
    [
      "Security overview",
      "Audits",
      "Windows assessment",
      "Imports",
      "Regulatory mapping",
      "Risk assessment",
      "Risk register",
      "Remediation plan",
      "Evidence",
      "Reports",
      "Settings",
      "Network assessment",
      "Asset inventory",
      "Control review",
      "NIST CSF 2.0",t("Guided Audit","Audit guidé"),
    ],
    [
      "Vue d’ensemble",
      "Audits",
      "Évaluation Windows",
      "Imports",
      "Référentiels",
      "Évaluation des risques",
      "Registre des risques",
      "Plan de remédiation",
      "Preuves",
      "Rapports",
      "Paramètres",
      "Évaluation réseau",
      "Inventaire des actifs",
      "Revue des contrôles",
      "NIST CSF 2.0",t("Guided Audit","Audit guidé"),
    ],
  );
const L = (k) =>
  a?.labels?.[k] ||
  {
    PASS: t("Pass", "Réussi"),
    FAIL: t("Fail", "Échec"),
    PARTIAL: t("Partial", "Partiel"),
    MANUAL_REVIEW: t("Manual review", "Revue manuelle"),
    NOT_ASSESSED: t("Not assessed", "Non évalué"),
    NOT_APPLICABLE: t("Not applicable", "Non applicable"),
    ERROR: t("Error", "Erreur"),
    INSUFFICIENT_PERMISSIONS: t("Access limited", "Accès limité"),
    ok: t("Verified", "Vérifié"),
    missing: t("Missing", "Absent"),
    modified: t("Modified", "Modifié"),
    absent: t("Not installed", "Non installé"),
    mismatch: t("Mismatch", "Écart"),
    draft: t("Draft", "Brouillon"),
    unscored: t("Unscored", "Sans score"),
    linked: t("Linked", "Associé"),
    sim: t("Simulated", "Simulation"),
    network_import: t("Network report imported", "Rapport réseau importé"),
    local_snapshot: t(
      "Local configuration recorded",
      "Configuration locale enregistrée",
    ),
    asset_edit: t("Asset updated", "Actif mis à jour"),
    create: t("Audit started", "Audit démarré"),
    answer: t("Audit assessment", "Revue des contrôles"),
    save: t("Risk updated", "Risque modifié"),
    matrix: t("Matrix thresholds", "Seuils de la matrice"),
    lifecycle: t("Risk review", "Revue du risque"),
    guide:t("Guided Audit","Audit guidé"),
    profile:t("NIST review","Revue NIST"),
    scan: t("Check", "Contrôle"),
    upload: t("Import", "Import"),
    combine: t("Combined", "Rapprochement"),
    restore: t("Restored", "Restauration"),
    manifest: t("Manifest", "Manifeste"),
    note: t("Review", "Revue"),
    report: t("Report", "Rapport"),
    pass: t("Pass", "Réussi"),
    fail: t("Fail", "Échec"),
    unknown: t("Unknown", "Inconnu"),
    review: t("Review", "Revue"),
    na: t("N/A", "S.O."),
    error: t("Error", "Erreur"),
  }[k] ||
  k;
const badge = (k, s = L(k)) => `<span class="badge ${esc(k)}">${esc(s)}</span>`;
const btn = (text, action, cls = "", n = -1) =>
  `<button type="button" class="${cls}" data-do="${esc(action)}">${n < 0 ? "" : icon(n)}${esc(text)}</button>`;
const opt = (k, s, v) =>
  `<option value="${esc(k)}" ${k === v ? "selected" : ""}>${esc(s)}</option>`;
const select = (name, label, items, v = "") =>
  `<label>${label}<select name="${name}">${items.map(([k, s]) => opt(k, s, v)).join("")}</select></label>`;
const field = (key, label, attr = "", value = "") =>
  `<label>${label}<input name="${key}" ${attr} value="${esc(value)}"></label>`;
const area = (k, label, v = "") =>
  `<label class="wide">${label}<textarea maxlength="400" name="${k}">${esc(v)}</textarea></label>`;
const check = (key, label, on = false) =>
  `<label class="check"><input type="checkbox" name="${key}" ${on ? "checked" : ""}>${esc(label)}</label>`;
const box = (title, content) =>
  `<section class="card stack"><h2>${title}</h2>${content}</section>`;
const hint = (s, w = false) =>
  `<p class="hint ${w ? "attention" : ""}">${s}</p>`;
const date = (s) =>
  new Date(s).toLocaleString(fr ? "fr-FR" : "en-GB", {
    dateStyle: "medium",
    timeStyle: "short",
  });
const metric = (i, label, n, desc, kind = "") =>
  `<section class="metric"><div class="between"><p>${label}</p><span class="mark ${kind}">${icon(i)}</span></div><b>${n}</b><p><small>${esc(desc)}</small></p></section>`;
const emptyMessage = () =>
  ({
    0: t("No saved audits yet.", "Aucun audit enregistré."),
    1: t(
      "Start an audit to see it here.",
      "Démarrez un audit pour le retrouver ici.",
    ),
    2: t(
      "Run checks or import a Windows assessment.",
      "Lancez des contrôles ou importez une évaluation Windows.",
    ),
    3: t(
      "Import the CSV to preview its records.",
      "Importez le CSV pour examiner son contenu.",
    ),
    4: t(
      "Check source availability in Settings.",
      "Vérifiez les sources dans les paramètres.",
    ),
    8: t(
      "Import evidence before generating a manifest.",
      "Importez des preuves avant de générer un manifeste.",
    ),
    9: t(
      "Generated reports will appear here.",
      "Les rapports générés apparaîtront ici.",
    ),
    10: t("No local backup yet.", "Aucune sauvegarde locale."),
  })[page] ||
  t(
    "No matching findings. Check your filters and evidence.",
    "Aucun constat correspondant. Vérifiez les filtres et les preuves.",
  );
const table = (heads, rows) =>
  rows.length
    ? `<div class="scroll" tabindex="0"><table><thead><tr>${heads.map((x) => `<th>${x}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((s) => `<td>${s}</td>`).join("")}</tr>`).join("")}</tbody></table></div><div class="pager between" hidden></div>`
    : `<p class="muted">${emptyMessage()}</p>`;
const search = () =>
  `<input type="search" aria-label="${t("Search", "Recherche")}" placeholder="${t("Search records…", "Rechercher…")}">`;
const newButton = () =>
  btn(t("New audit", "Nouvel audit"), "new", "primary", 12);
function notify(msg, kind = "success") {
  clearTimeout(timer);
  let n = $("#notice");
  n.dataset.kind = kind;
  n.textContent = msg;
  n.hidden = false;
  timer = setTimeout(() => (n.hidden = true), 5500);
}
async function api(op, data = {}, id = a?.id) {
  loading(
    {
      report: t(
        "Generating reports and checking files…",
        "Génération des rapports et contrôle des fichiers…",
      ),
      backup: t(
        "Copying and verifying evidence…",
        "Copie et vérification des preuves…",
      ),
      restore: t(
        "Checking the backup and restoring data…",
        "Contrôle de la sauvegarde et restauration…",
      ),
      combine: t(
        "Checking scope, provenance and hashes…",
        "Contrôle du périmètre, de la provenance et des empreintes…",
      ),
      local_preview: t(
        "Reading this PC’s interface settings…",
        "Lecture des interfaces de ce poste…",
      ),
      local_snapshot: t(
        "Verifying the configuration and updating inventory…",
        "Vérification de la configuration et mise à jour de l’inventaire…",
      ),
      network_import: t(
        "Validating XML and updating inventory…",
        "Validation du XML et mise à jour de l’inventaire…",
      ),
      upload: t("Validating file…", "Validation du fichier…"),
      scan: state?.checks[data.code],
    }[op],
  );
  const res = await fetch("/api", {
    method: "POST",
    headers: { "X-Workspace": token, "Content-Type": "application/json" },
    body: JSON.stringify({ op, id, revision: a?.revision || 0, data }),
  });
  if (!res.ok)
    throw Error(
      res.status === 403
        ? t(
            "Reopen the private launch link.",
            "Rouvrez le lien privé de démarrage.",
          )
        : op === "combine"
          ? t(
              "Scope validation failed. Check the original files, provider versions, window and trusted digest.",
              "Échec de validation. Vérifiez les originaux, les versions, la période et l’empreinte de confiance.",
            )
          : op === "network_import"
            ? t(
                "Check authorization, scope, XML format and duplicate reports.",
                "Vérifiez l’autorisation, le périmètre, le format XML et les doublons.",
              )
            : op === "inventory_export"
              ? t(
                  "Verify original evidence before exporting.",
                  "Vérifiez les preuves originales avant l’export.",
                )
              : op === "local_snapshot"
                ? t(
                    "Could not confirm the configuration. Close this window and review the current settings again.",
                    "Impossible de confirmer la configuration. Fermez cette fenêtre et vérifiez à nouveau les paramètres.",
                  )
                : op === "local_preview"
                  ? t(
                      "Local settings unavailable. Check Windows permissions.",
                      "Configuration locale indisponible. Vérifiez les autorisations Windows.",
                    )
                  : op === "upload"
                    ? t(
                        "Import rejected. Check file type, size, encoding, version and simulation mode.",
                        "Import refusé. Vérifiez le type, la taille, l’encodage, la version et le mode de simulation.",
                      )
                    : t(
                        "Could not save. Check the inputs and evidence integrity, then reopen the audit.",
                        "Échec. Vérifiez les données et l’intégrité des preuves, puis rouvrez l’audit.",
                      ),
    );
  let result = await res.json();
  if (
    !["download", "shutdown", "inventory_export", "local_preview"].includes(op)
  ) {
    state = result;
    a = result.audit;
    fr = state.settings.lang === "fr";
  }
  return result;
}
// Keep form snapshots in memory only. Include selected files and unchecked inputs.
const initialForms = new WeakMap();
function formValues(form) {
  return JSON.stringify(Array.from(form.elements, el => {
    if (el.type === "file") return Array.from(el.files, f => [f.name, f.size, f.lastModified]);
    if (el.type === "checkbox" || el.type === "radio") return el.checked;
    return el.value;
  }));
}
function watchForm(form) {
  if (form) initialForms.set(form, formValues(form));
}
function changedForm(form) {
  return initialForms.has(form) && initialForms.get(form) !== formValues(form);
}
function allowDiscard(form) {
  return !changedForm(form) || confirm(t("Discard unsaved changes?", "Abandonner les modifications non enregistrées ?"));
}
$("dialog").addEventListener("cancel", event => {
  if (!allowDiscard($("#modal"))) event.preventDefault();
});
window.addEventListener("beforeunload", event => {
  if (changedForm($("main form")) || changedForm($("dialog[open] form"))) {
    event.preventDefault();
    event.returnValue = true;
  }
});
function draw(dest = page) {
  if (page !== dest) cell = level = "";
  page = dest;
  document.documentElement.lang = fr ? "fr" : "en";
  const names = titles();
  $("#rail").innerHTML =
    `<div class="brand">${icon(11)}<div>CyberAudit<span>-TN</span></div></div>` +
    [0, 15, 1, 2, 11, 12, 3, 4, 13, 14, 5, 6, 7, 8, 9, 10]
      .map(
        (i) =>
          (i === 0 || i === 2 || i === 5 || i === 8
            ? `<div class="navtitle">${{ 0: t("Workspace", "Espace de travail"), 2: t("Assessment", "Évaluation"), 5: t("Risk & treatment", "Risques et traitement"), 8: t("Records", "Dossiers") }[i]}</div>`
            : "") +
          btn(
            names[i],
            "page:" + i,
            "navitem" + (i === page ? " active" : ""),
            i === 11 ? 20 : i === 12 ? 21 : i >= 13 ? 4 : i,
          ),
      )
      .join("") +
    `<div class="foot"><div class="row"><span class="led"></span>${t("Local workspace", "Espace local")}</div><small>127.0.0.1 · v1.4.0</small></div>`;
  $("header").innerHTML =
    btn("Menu", "menu", "menu", 15) +
    `<div class="crumb">${icon(1)}<small>${t("Workspace", "Espace local")}</small>${icon(13)}<b>${names[page]}</b></div><select id="auditSwitch" aria-label="Audit">${!a ? opt("", t("Open audit", "Ouvrir un audit"), "") : ""}${state.audits.map((o) => opt(o.id, o.info.organization + " / " + o.info.asset, a?.id)).join("")}</select>` +
    btn(fr ? "EN" : "FR", "lang", "mini") +
    `<div class="avatar">${esc(a?.info.auditor.slice(0, 2).toUpperCase() || "TN")}</div>`;
  $("main").innerHTML =
    `<div class="between title"><div><h1>${names[page]}</h1><p class="sub">${a ? esc(a.info.organization) + " · " + esc(a.info.asset) + " " + (a.info.simulated ? badge("sim") : "") : t("Local Windows audit workspace", "Espace local d’audit Windows")}</p></div>${page===0?btn(t("Start Audit","Lancer l’audit"),"page:15","primary",12):page === 1 ? newButton() : a ? badge("ok", t("Saved locally", "Enregistré localement")) : ""}</div>` +
    (page===0?guideBoard():a?.guide&&page!==15?'<div class="row">'+btn(t("Resume audit","Reprendre l’audit")+" · "+guideNames()[a.guide.step-1],"page:15","mini")+'</div>':"")+
    (!a && page > 1 && page !== 10 && page!==15
      ? welcome()
      : a && !a.rows.length && !a.risks.length && [5,6,7].includes(page)
        ? box(t("Start a risk assessment","Commencer une appréciation des risques"),
            hint(t("Create a scenario or import an assessment. Check the integrity of any missing sources.",
                   "Créez un scénario ou importez une évaluation. Vérifiez l’intégrité des sources manquantes.")) +
            riskTools() + btn(titles()[a.native ? 8 : 2], "page:"+(a.native ? 8 : 2)))
        : [
            overview,
            audits,
            windowsView,
            integrations,
            mapping,
            riskEdit,
            register,
            plan,
            evidence,
            reports,
            settings,
            networkView,
            inventoryView,
            questionnaireView,csPage,guidePage,
          ][page]());
  if ($("#csRows")) csRows();
  if ($("#questionFilters")) filterQuestions();
  if ($("#riskRows")) riskTable();
  if ($("#assetRows")) renderAssets();
  if ($("#controlList")) renderControls();
  filterRows();
  updateChecks();
  pairingStatus();
  explainDisclosure();
  watchForm($("main form"));
  $("#rail").classList.remove("show");
}
function welcome() {
  return box(
    t("Start an authorized assessment", "Démarrer une évaluation autorisée"),
    `<p>${t("Start or resume a local audit.", "Démarrez un nouvel audit ou reprenez une session enregistrée. Les preuves restent sur ce poste.")}</p><div class="row">${newButton()}${btn(t("Saved audits", "Audits enregistrés"), "page:1")}</div>`,
  );
}
function chart() {
  const counts = {},
    colors = {
      PASS: "#0c9080",
      FAIL: "#db5966",
      PARTIAL: "#eda342",
      MANUAL_REVIEW: "#5273b6",
      NOT_ASSESSED: "#9cabc0",
      INSUFFICIENT_PERMISSIONS: "#9676b8",
      ERROR: "#c83361",
      NOT_APPLICABLE: "#6bbcc7",
    };
  for (let r of a.rows) counts[r.status] = (counts[r.status] || 0) + 1;
  let offset = 0,
    legend = "";
  let arcs = Object.entries(counts)
    .sort()
    .map(([s, n]) => {
      let pc = (n * 100) / a.rows.length;
      let circle = `<circle cx="60" cy="60" r="47" fill="none" stroke="${colors[s]}" stroke-width="13" pathLength="100" stroke-dasharray="${Math.max(0.05, pc - 0.8)} 100" stroke-dashoffset="${-offset}" transform="rotate(-90 60 60)"/>`;
      offset += pc;
      legend += `<div class="between"><span class="row"><svg class="dot" viewBox="0 0 10 10"><circle cx="5" cy="5" r="5" fill="${colors[s]}"/></svg>${L(s)}</span><b>${n}</b></div>`;
      return circle;
    })
    .join("");
  return `<div class="chart"><svg class="ring" viewBox="0 0 120 120"><circle cx="60" cy="60" r="47" fill="none" stroke="#eef2f6" stroke-width="13"/>${arcs}<text x="60" y="61" text-anchor="middle" class="number">${a.rows.length}</text><text x="60" y="75" text-anchor="middle">${t("Records", "Constats")}</text></svg><div class="legend">${legend || t("No observations yet", "Aucune observation")}</div></div>
`;
}
function overview() {
  if (!a) return welcome() + audits();
  const n = a.rows.length,
    scored = a.risks.filter((x) => x.score),
    awaiting = a.risks.filter((r) => r.validation === "awaiting").length,
    links = new Set(a.rows.flatMap((r) => r.links.map((l) => l.id))),
    bad = Object.values(a.integrity).filter((x) => x !== "ok").length;
  const steps = [
    [1, true, t("Scope recorded", "Périmètre enregistré")],
    [2, n > 0, t("Collect or import evidence", "Collecter ou importer")],
    [4, links.size > 0, t("Control references", "Références de contrôle")],
    [
      5,
      n > 0 && !a.risks.some((r) => r.validation === "awaiting"),
      t("Review eligible findings", "Coter les constats"),
    ],
    [
      9,
      a.files.some((r) => r.kind === "report"),
      t("Generate a snapshot", "Générer un rapport"),
    ],
  ];
  const done = steps.filter((x) => x[1]).length,
    next = bad ? 8 : steps.find((x) => !x[1])?.[0];
  const scoreSummary = scored.length
    ? scored.filter((r) => r.severity === "critical").length +
      " " +
      t("critical", "critiques")
    : !n
      ? t("Assessment pending", "Évaluation en attente")
      : awaiting
        ? t("Scores pending", "Cotation en attente")
        : a.risks.length
          ? t("Evidence needs review", "Preuves à examiner")
          : t("No eligible findings", "Aucun constat à coter");
  return (
    `<section class="hero between"><div><span class="eyebrow">${t("Active audit", "Audit actif")} · ${a.id.slice(0, 8)}</span><h2>${esc(a.info.organization)}</h2><p>${esc(a.info.scope)}</p><div class="row"><span class="status">${icon(2)}${esc(a.info.asset)}</span><small>${esc(a.info.auditor)} · ${date(a.updated)}</small></div></div>${btn(next ? t("Next · ", "Suite · ") + titles()[next] : t("View reports", "Voir les rapports"), "page:" + (next || 9), "", 13)}</section>` +
    (bad
      ? hint(
          t(
            "Evidence changed or missing. Review integrity before continuing.",
            "Preuves modifiées ou absentes. Vérifiez leur intégrité.",
          ),
          true,
        )
      : "") +
    `<div class="four">${metric(2, t("Assessments", "Évaluations"), n, !n ? t("Awaiting evidence", "Preuves attendues") : a.pin ? t("Two providers", "Deux fournisseurs") : t("Windows only", "Windows seul"), "blue")}${metric(5, t("Findings to score", "Constats à coter"), awaiting, !n ? t("Assessment pending", "Évaluation en attente") : awaiting ? t("Awaiting input", "Saisie requise") : t("None pending", "Aucun en attente"), "amber")}${metric(6, t("Scored risks", "Risques cotés"), scored.length, scoreSummary, "red")}${metric(4, t("Mapping links", "Correspondances"), links.size, "ANCS · ISO 27001")}</div>
 <div class="split">${box(t("Technical results", "Résultats techniques"), chart() + btn(t("View assessments", "Afficher les résultats"), "page:2", "flat", 13))}
 ${box(t("Audit progress", "Avancement de l’audit"), `<div><div class="between"><small>${t("Workflow milestones", "Étapes du dossier")}</small><b>${done} / 5</b></div><progress max="5" value="${done}"></progress></div><div class="steps">${steps.map(([i, yes, label]) => `<button ${next === i ? 'aria-current="step"' : ""} data-do="page:${i}"><span class="mark ${yes ? "" : "pending"}">${icon(yes ? 14 : i)}</span><span>${titles()[i]}<small>${label}</small></span>${icon(13)}</button>`).join("")}</div>`)}</div>` +
    csOverview()+historyBox(5)
  );
}
const fileLabel = (k) =>
  ({
    audit: t("Windows assessment", "Évaluation Windows"),
    nmap: "Nmap XML",
    local: t("Local configuration", "Configuration locale"),
    native: t("Windows assessment", "Évaluation Windows"),
    csv: "HardeningKitty CSV",
    attachment: t("Supporting evidence", "Pièce justificative"),
    scope: t("Scope record", "Attestation de périmètre"),
    manifest: t("Integrity manifest", "Manifeste d’intégrité"),
    ancs: "ANCS v3.1",
    iso: "ISO/IEC 27001:2022",
  })[k] || t("Document", "Document");
const disclosure = (mode) =>
  ({
    none: t("Full · confidential", "Intégral · confidentiel"),
    strict: t("Strict redaction", "Masquage strict"),
    targeted: t("Targeted redaction", "Masquage ciblé"),
  })[mode] || t("Check disclosure", "Vérifier la diffusion");
function activity(h) {
  const d = h.detail;
  switch (h.action) {
    case "guide":return esc(guideNames()[d.step-1]+(d.skip?" · "+d.skip:""));
    case "profile":return esc(d.ref+" · "+csLabel(d.after.status)+" · "+csLabel(d.after.comparison));
    case "matrix":
      return esc((d.before?.thresholds || [5,10,17]).join(" / ")+" → "+d.after.thresholds.join(" / "));
    case "network_import":
    case "local_snapshot":
      return (
        fileLabel(h.action === "network_import" ? "nmap" : "local") +
        " · " +
        esc(d.count)
      );
    case "asset_edit":
      return esc(a.assets?.[d.asset]?.history.at(-1)?.hostname || L("unknown"));
    case "scan":
      return (
        esc(state.checks[d.code] || d.code) +
        " · " +
        (d.new
          ? t("New run", "Nouvelle collecte")
          : t("Continuing run", "Collecte en cours")) +
        (d.status ? " " + badge(d.status) : "")
      );
    case "create":
      return esc(a.info.organization) + " · " + esc(a.info.asset);
    case "upload":
      return fileLabel(d.role);
    case "restore":
      return t("Workspace backup applied", "Sauvegarde restaurée");
    case "note":
      return esc(d.mapping) + " · " + esc(d.note);
    case "report":
      return disclosure(d.mode) + " · " + esc(d.folder);
    case "combine":
      return t(
        "Windows and HardeningKitty evidence paired",
        "Preuves Windows et HardeningKitty rapprochées",
      );
    case "manifest":
      return t(
        "Evidence hashes recorded",
        "Empreintes des preuves enregistrées",
      );
    default:
      return "—";
  }
}
function historyBox(n = 1000) {
  return box(
    t("Activity history", "Historique des opérations"),
    table(
      [t("When", "Date"), t("Activity", "Activité"), t("Details", "Détails")],
      state.history.slice(0, n).map((h) => [
        date(h.date),
        esc(L(h.action)),
        h.action === "answer" ? esc(h.detail.framework.toUpperCase()+" · "+h.detail.ref+" · "+answerLabels()[h.detail.status]) : h.detail.risk
          ? `<details><summary>${esc(a.risks.find((r) => r.id === h.detail.risk)?.finding || t("Archived finding", "Constat archivé"))} · ${esc(L(h.detail.after.progress))}</summary>${suggestionHistory(h.detail.suggestion)}${[
              "before",
              "after",
            ]
              .map(
                (k) =>
                  `<p><b>${k === "before" ? t("Before", "Avant") : t("After", "Après")}</b><br>${Object.entries(
                    h.detail[k] || {},
                  )
                    .filter(([, v]) => v != null)
                    .map(
                      ([key, v]) =>
                        esc(L(key)) +
                        " · " +
                        esc(
                          [
                            "progress",
                            "validation",
                            "treatment",
                            "confidence",
                          ].includes(key)
                            ? L(v)
                            : key === "lifecycle" ? lifeHistory(v) : v,
                        ),
                    )
                    .join("<br>")}</p>`,
              )
              .join("")}</details>`
          : activity(h),
      ]),
    ),
  );
}
function audits() {
  return (
    box(
      t("Saved audits", "Audits enregistrés"),
      search() +
        table(
          [
            t("Organization", "Organisation"),
            t("Asset", "Actif"),
            t("Auditor", "Auditeur"),
            t("Updated", "Mise à jour"),
            t("Actions", "Actions"),
          ],
          state.audits.map((x) => [
            `<b>${esc(x.info.organization)}</b> ${x.info.simulated ? badge("sim") : ""}<small>${esc(x.info.scope)}</small>`,
            esc(x.info.asset),
            esc(x.info.auditor),
            date(x.updated),
            btn(t("Open", "Ouvrir"), "open:" + x.id, "mini") +
              (a?.id === x.id
                ? btn(t("Delete", "Supprimer"), "delete", "flat danger mini")
                : ""),
          ]),
        ),
    ) + (a ? historyBox() : "")
  );
}
function modal(title, body, action, submit) {
  const d = $("dialog");
  d.innerHTML = `<form id="modal" class="stack" data-action="${action}"><div class="between"><h2>${title}</h2>${btn(t("Close", "Fermer"), "close", "flat mini", 18)}</div>${body}<p id="msg" role="alert" class="error"></p><div class="row">${btn(t("Cancel", "Annuler"), "close")}<button class="primary">${submit}</button></div></form>`;
  d.querySelector("h2").id = "dialogTitle";
  d.setAttribute("aria-labelledby", "dialogTitle");
  if (!d.open) d.showModal();
  const form = $("#modal");
  queueMicrotask(() => watchForm(form));
}
function create() {
  modal(
    t("New audit", "Nouvel audit"),
    `<div class="form">${field("organization", t("Organization", "Organisation"), 'required maxlength="150"')}${field("auditor", t("Auditor", "Auditeur"), 'required maxlength="150"')}${field("asset", t("Audited asset", "Actif audité"), 'required maxlength="150"')}${select(
      "simulated",
      t("Data type", "Type de données"),
      [
        ["no", t("Authorized real evidence", "Preuves réelles autorisées")],
        ["yes", t("Simulation only", "Simulation uniquement")],
      ],
    )}${area("scope", t("Authorized assessment scope", "Périmètre autorisé"))}</div>${check("authorized", t("I confirm authorization for this scope.", "Je confirme l’autorisation pour ce périmètre."))}`,
    "create",
    t("Start audit", "Démarrer l’audit"),
  );
  $("#modal [name=scope]").required = true;
  $("#modal [name=authorized]").required = true;
}
function upload(role, label, extensions) {
  return `<label class="drop" data-role="${role}">${icon(17)}<span>${label}</span><small>${t("Drop one file here", "Déposez un fichier ici")} · ${extensions} · ${extensions.includes(".pdf") ? t("PDF up to 12 MB", "PDF jusqu’à 12 Mo") : ""}${extensions !== ".pdf" ? t(" 2 MB per text file", " 2 Mo par fichier texte") : ""}</small><span class="pick">${t("Choose file", "Choisir un fichier")}</span><input type="file" accept="${extensions}" data-import="${role}"></label>`;
}
function updateChecks() {
  const output = $("#selected");
  if (output && a.info.simulated) {
    output.textContent = t(
      "Simulation · import only",
      "Simulation · import uniquement",
    );
    return;
  }
  if (output)
    output.textContent =
      t("Selected checks", "Contrôles sélectionnés") +
      " · " +
      all(".checkgrid input:checked").length +
      " / " +
      Object.keys(state.checks).length;
}
function windowsView() {
  const rows = a.rows.filter((r) => r.provider === "native");
  return (
    box(
      t("Read-only checks", "Contrôles en lecture seule"),
      hint(
        t(
          "Run only on the authorized local asset. No elevation or configuration changes. A new run replaces the active selection and clears the combination. Earlier evidence is retained.",
          "Exécuter uniquement sur le poste local autorisé. Aucun changement ni élévation. Une nouvelle collecte remplace la sélection active et dissocie les sources. Les originaux sont conservés.",
        ),
      ) +
        `<div class="between"><b id="selected" aria-live="polite"></b><b>${t("Completed checks", "Contrôles terminés")} · ${rows.length} / ${Object.keys(state.checks).length}</b></div>` +
        (a.native && a.integrity[a.native] === "ok"
          ? btn(
              t("Download original JSON", "Télécharger le JSON original"),
              "download:" + a.native,
              "mini",
              16,
            )
          : "") +
        (a.info.simulated
          ? hint(
              t(
                "Simulation mode disables live checks.",
                "Les contrôles réels sont désactivés en simulation.",
              ),
            )
          : `<div class="checkgrid">${Object.entries(state.checks)
              .map(([k, s]) => check(k, s, true))
              .join(
                "",
              )}</div><div class="row">${btn(t("Run audit", "Lancer l’audit"), "scan", "primary", 2)}${a.collected && !a.pin && rows.length < 10 ? btn(t("Resume missing checks", "Reprendre les contrôles restants"), "resume") : ""}${btn(t("Select all / none", "Tout sélectionner / aucun"), "toggle")}</div><div id="progress" role="status"></div>`) +
        upload(
          "native",
          t(
            "Import results",
            "Importer les résultats",
          ),
          ".json",
        ),
    ) +
    box(
      t("Native observations", "Observations Windows"),
      search() +
        table(
          [
            t("Check", "Contrôle"),
            t("Status", "État"),
            t("Observed evidence", "Preuve observée"),
            t("Expected", "Attendu"),
          ],
          rows.map((r) => [
            `<b>${esc(state.checks[r.control])}</b><small>${r.control} · ${date(r.collected)}</small>`,
            badge(r.status),
            esc(r.observed),
            esc(r.expected),
          ]),
        ),
    )
  );
}
function pairingStatus() {
  const input = $("[name=pin]");
  if (!input) return;
  const missing = ["native", "csv", "scope"]
    .filter((k) => !a[k] || a.integrity[a[k]] !== "ok")
    .map(fileLabel);
  if (!/^[a-f0-9]{64}$/i.test(input.value.trim())) missing.push("SHA-256");
  const paired =
    a.pin && !missing.length && a.pin === input.value.trim().toLowerCase();
  $("#pairing").innerHTML =
    `<progress max="4" value="${4 - missing.length}"></progress>` +
    (missing.length
      ? hint(
          t("Missing or invalid inputs", "Éléments absents ou invalides") +
            " · " +
            missing.join(", "),
          true,
        )
      : paired
        ? badge("ok", t("Pairing validated", "Rapprochement validé"))
        : hint(
            t(
              "Inputs ready. Validate before using the CSV.",
              "Éléments disponibles. Validez avant d’utiliser le CSV.",
            ),
          ));
  $('[data-do="combine"]').disabled = !!missing.length;
}
function integrations() {
  const d = state.catalog.dependency;
  return (
    box(
      "1 · " + t("Windows baseline", "Référence Windows"),
      hint(
        t(
          "Import the original Windows JSON for this authorized session.",
          "Importez le JSON Windows original de cette session autorisée.",
        ),
      ) +
        btn(
          t("Open Windows assessment", "Ouvrir l’évaluation Windows"),
          "page:2",
          "mini",
          2,
        ) +
        badge(
          a.native && a.integrity[a.native] === "ok" ? "ok" : "missing",
          a.native && a.integrity[a.native] === "ok"
            ? t("Windows JSON available", "JSON Windows disponible")
            : t("Windows JSON required", "JSON Windows requis"),
        ),
    ) +
    box(
      "2 · HardeningKitty 0.9.4",
      `<div class="between"><b>${t("Optional distribution", "Distribution facultative")}</b>${badge(d)}</div>` +
        hint(
          t(
            "Keep the CSV and collection log. No tool runs automatically.",
            "Conservez le CSV et le journal. Aucun outil ne se lance automatiquement.",
          ),
        ) +
        hint(
          t(
            "Ask the authorized collector for Audit mode, version 0.9.4, user list finding_list_0x6d69636b_user.csv, and an unedited export. Keep the independently recorded scope digest separate.",
            "Demandez au collecteur autorisé le mode Audit, la version 0.9.4, la liste finding_list_0x6d69636b_user.csv et un export intact. Conservez séparément l’empreinte du périmètre.",
          ),
        ) +
        select("encoding", t("CSV encoding", "Encodage CSV"), [
          ["auto", "Auto"],
          ["cp1252", "Windows-1252"],
        ]) +
        upload(
          "csv",
          t(
            "Import HardeningKitty evidence",
            "Importer les preuves HardeningKitty",
          ),
          ".csv",
        ),
    ) +
    box(
      t(
        "3 · Confirm scope and combine evidence",
        "3 · Confirmer le périmètre et rapprocher les preuves",
      ),
      hint(
        t(
          "Ask the audit owner for the approved scope JSON linking both exports. Obtain its trusted SHA-256 separately. Only matching device, profile, session, time window, baseline and originals may be combined.",
          "Demandez au responsable le JSON de périmètre approuvé qui relie les deux exports. Obtenez son SHA-256 séparément. Le poste, le profil, la session, la période, la référence et les originaux doivent correspondre.",
        ),
      ) +
        upload(
          "scope",
          t("Import scope record", "Importer l’attestation"),
          ".json",
        ) +
        field(
          "pin",
          t("Trusted scope SHA-256", "SHA-256 de confiance"),
          'maxlength="64"',
          a.pin,
        ) +
        '<div id="pairing" aria-live="polite"></div>' +
        btn(
          t("Validate and combine", "Valider et rapprocher"),
          "combine",
          "primary",
          14,
        ),
    ) +
    box(
      t("Import preview", "Aperçu de l’import") + " · " + a.preview.length,
      search() +
        table(
          [
            "ID",
            t("Assessment", "Évaluation"),
            t("Original", "Original"),
            t("Normalized", "Normalisé"),
            t("Observation", "Observation"),
            t("Limitations", "Limites"),
          ],
          a.preview.map((r) => [
            esc(r.control),
            esc(r.name),
            esc(r.original_status),
            badge(r.status),
            esc(r.observed) || t("Missing", "Absente"),
            [
              r.default_used ? t("Inferred default", "Valeur déduite") : "",
              r.duplicate_of ? t("Duplicate", "Doublon") : "",
              r.conflict ? t("Conflict", "Conflit") : "",
              ...r.limitations,
            ]
              .filter(Boolean)
              .map(esc)
              .join(" · "),
          ]),
        ),
    )
  );
}
function assessmentPanel() {
  const categories = state.catalog.assessment.categories;
  return box(
    t("Control catalog", "Catalogue des contrôles") + " · " +
      (framework === "ANCS" ? "ANCS v3.1" : "ISO/IEC 27002:2022"),
    `<div class="row">
      <select id="controlCategory" aria-label="${t("Category","Catégorie")}">
        <option value="">${t("All categories","Toutes les catégories")}</option>
        ${Object.entries(categories).map(([id, labels]) =>
          `<option value="${id}">${id} · ${esc(labels[+fr])}</option>`).join("")}
      </select>
      <input type="search" id="controlQuery" aria-label="${t("Find a control","Chercher un contrôle")}" placeholder="${t("Reference, topic or check","Référence, sujet ou test")}">
    </div>
    <small>${t("Approved technical references only. Each control requires an auditor decision.",
      "Références techniques approuvées uniquement. Chaque contrôle exige une décision humaine.")}</small>
    <div id="controlCounts" role="status"></div><div id="controlList"></div>`
  );
}

function renderControls() {
  const data = state.catalog.assessment;
  const category = $("#controlCategory").value;
  const query = $("#controlQuery").value.trim().toLowerCase();
  const sources = new Set(a.availableSources);
  // Extra evidence must be verified manually, outside the source inventory.
  const present = link => !link.condition && sources.has(link.source);
  const names = {
    local: t("Local snapshot","Relevé local"), nmap: "Nmap XML",
    owner: t("Asset owner","Responsable de l’actif"),
    criticality: t("Asset criticality","Criticité de l’actif"),
  };
  const modes = {
    automated: t("Automated check","Test automatisé"),
    import: t("Imported evidence","Preuve importée"),
    manual: t("Manual entry","Saisie manuelle"),
  };
  const rows = data.controls.filter(c => (!category || c.ref.startsWith(category + ".")) &&
    [c.ref, ...c.summary, ...c.links.flatMap(l => [l.source, names[l.source], l.legacy])]
      .join(" ").toLowerCase().includes(query));
  const mapped = rows.filter(c => c.links.length).length;
  const conditional = rows.filter(c => c.links.length && c.links.every(l => l.condition)).length;
  const observed = rows.filter(c => c.links.some(present)).length;
  $("#controlCounts").innerHTML = `<div class="row"><b>${rows.length} ${t("controls","contrôles")}</b>
    · ${mapped - conditional} ${t("mapped unconditionally","avec lien sans condition")}
    · ${conditional} ${t("conditional only","sous condition uniquement")} · ${observed} ${t("with evidence","avec preuve")}
    · ${rows.length - mapped} ${t("manual only","uniquement manuels")}</div>`;
  $("#controlList").innerHTML = rows.map(c => {
    const ref = framework === "ANCS" ? "ancs" : "iso";
    const title = c.links.length ? t("Technical reference","Référence technique") : t("Manual","Manuel");
    return `<details><summary><b>${c.ref}</b> · ${esc(c.summary[+fr])}
      <small>p. ${c[ref]} · ${title}</small></summary>
      <small>${esc(data.categories[c.ref[0]][+fr])} · ANCS p. ${c.ancs} · ISO 27002 p. ${c.iso}</small>
      ${c.links.map(l => {
        const source = names[l.source] || (/^\d+$/.test(l.source) ? "HardeningKitty " : "Windows ") + l.source;
        const role = l.relevance === "direct" ? t("Direct","Directe") : t("Supporting","À l’appui");
        return `<p><b>${esc(l.approvedReferences[ref] || l.legacy)} · ${esc(source)}</b> · ${modes[l.mode]} · ${role} ·
          ${l.condition ? t("Conditional","Sous condition") : present(l) ? t("Recorded","Enregistrée") : t("Unavailable","Indisponible")}
          <br>${esc((framework === "ISO2" && l.isoReason || l.reason)[+fr])} · ${esc(l.limit[+fr])}
          ${l.condition ? "<br>" + esc(l.condition[+fr]) : ""}</p>`;
      }).join("") || hint(t("Technical evidence unavailable. Request records and verify practice.",
        "Preuve technique indisponible. Demander les justificatifs et vérifier les pratiques."))}
      </details>`;
  }).join("") || hint(t("No matches","Aucun résultat"));
}

function mapping() {
  const tabs = {
    ANCS: "ANCS v3.1",
    ISO2: "ISO/IEC 27002:2022",
    ISO: "ISO/IEC 27001:2022 · " + t("Optional","Facultatif"),
  };
  return `<div class="tabs">${Object.entries(tabs).map(([k, label]) =>
    btn(label, "framework:" + k, k === framework ? "on" : "")).join("")}
    ${btn(t("Manage sources", "Gérer les sources"), "page:10", "flat")}</div>` +
    (framework === "ISO" ? "" : assessmentPanel()) +
    (framework === "ISO2" ? "" : regulatoryReview());
}

function regulatoryReview() {
  let list = state.catalog.rules.filter((r) => r.framework === framework),
    hits = new Set(a.rows.flatMap((r) => r.links.map((l) => l.id)));
  return (
    (framework === "ISO" && state.catalog.desktop
      ? hint(
          t(
            "Standalone Windows review uses the 1.0.0 mapping revision. Previous collector approvals do not transfer.",
            "La revue Windows autonome utilise la révision 1.0.0. Les approbations des versions précédentes ne sont pas transférées.",
          ),
          true,
        )
      : "") +
    hint(
      t(
        "Approvals cover a specific source and mapping revision. Changes require a fresh owner review. Notes do not approve links. All regulatory conclusions remain MANUAL_REVIEW.",
        "Chaque approbation vise une source et une révision précises. Toute modification exige une nouvelle revue du responsable. Une note ne valide aucun lien. Toute conclusion reste MANUAL_REVIEW.",
      ),
    ) +
    `<div class="four">${metric(4, t("Catalog controls", "Contrôles du catalogue"), new Set(list.map((x) => x.ref)).size, framework)}${metric(6, t("Catalog mappings", "Liens du catalogue"), list.length, t("Catalog", "Catalogue"), "blue")}${metric(11, t("Verified", "Vérifiés"), list.filter((x) => x.verified).length, t("Catalog · owner decisions", "Catalogue · décisions du responsable"))}${metric(8, t("Audit coverage", "Couverture de l’audit"), list.filter((x) => hits.has(x.id)).length + " / " + list.length, t("Current audit", "Audit actif"), "amber")}</div>` +
    box(
      t("Mapping review", "Revue des correspondances"),
      search() +
        table(
          [
            "ID",
            t("Reference", "Référence"),
            t("Assessment", "Évaluation"),
            t("Status", "État"),
            t("Rationale and limitations", "Justification et limites"),
          ],
          list.map((r) => {
            let [reason, limits, applies] =
              fr && r.french
                ? r.french
                : [r.rationale, r.limits, r.applicability];
            return [
              r.id,
              `<b>${r.ref}</b><small>p. ${r.pages}</small>`,
              esc(r.control) + "<small>" + esc(r.provider) + "</small>",
              badge(r.verified ? "ok" : "draft") +
                (hits.has(r.id)
                  ? badge("linked")
                  : badge("absent", t("Not linked", "Sans lien"))),
              `<details><summary>${esc(r.summary?.[+fr] || t("Review", "Examiner"))}</summary><p>${esc(reason)}</p><p>${esc(applies)}</p><p>${esc(limits)}</p><code>${esc(r.id + (state.catalog.desktop && r.framework === "ISO" && r.provider === "native" ? "@1.0.0" : ""))} · ${esc(r.revision)}</code><p>${esc(a.reviews[r.id])}</p></details>${btn(t("Review note", "Note de revue") + " · " + r.id, "note:" + r.id, "mini")}`,
            ];
          }),
        ),
    )
  );
}
const stages = ["open", "in_progress", "pending_verification", "closed"];
const levels = ["critical", "high", "medium", "low"];
const thresholds = () => a.method?.thresholds || [5,10,17];
const classify = (n) => levels[3-thresholds().filter(x=>n>=x).length];
const refs = (r) =>
  [r.ancs && "ANCS " + r.ancs, r.iso && "ISO " + r.iso]
    .filter(Boolean)
    .join(" · ");
function riskEdit() {
  return (
    hint(
      t(
        "Score observed FAIL and PARTIAL findings or create a scenario. Only current scores with a rationale enter the matrix.",
        "Cotez les constats FAIL et PARTIAL observés ou créez un scénario. Seuls les scores actuels justifiés entrent dans la matrice.",
      ),
    ) + riskList()
  );
}
function riskList() {
  const progress =
    page === 7
      ? `<select id="stage" aria-label="${t("Progress", "Avancement")}">${opt("", t("All stages", "Toutes les étapes"), "")}${stages.map((k) => opt(k, L(k))).join("")}</select>`
      : "";
  return box(
    page === 7
      ? t("Corrective actions", "Actions correctives")
      : t("Findings", "Constats"),
    riskTools() + `<div class="row toolbar">${search()}<select id="severity" aria-label="${t("Severity", "Gravité")}">${opt("", t("All findings", "Tous les constats"), level)}${[...levels, "unscored", "awaiting", ...(page === 7 ? [] : ["evidence"]), "provisional", "validated"].map((k) => opt(k, L(k), level)).join("")}</select>${progress}${btn(t("Score ↕", "Score ↕"), "sort", "mini")}${btn(t("Reset", "Réinitialiser"), "clear", "mini")}</div><div id="riskRows"></div>`,
  );
}
function register() {
  const scores = a.risks.filter((x) => x.score);
  let cells = "";
  for (let y = 5; y > 0; y--) {
    cells += `<b>${y}</b>`;
    for (let x = 1; x <= 5; x++) {
      const pos = y + "-" + x;
      cells += `<button data-do="cell:${pos}" class="${classify(y * x)} ${pos === cell ? "sel" : ""}" aria-label="${L("likelihood")} ${y} × ${L("impact")} ${x}">${scores.filter((r) => r.impact === x && r.likelihood === y).length}</button>`;
    }
  }
  return (
    `<div class="split">${box(
      t("Risk matrix", "Matrice des risques"),
      `<div class="row"><span class="axis">${L("likelihood")}</span><div class="matrix">${cells}<span></span>${[1, 2, 3, 4, 5].map((x) => "<b>" + x + "</b>").join("")}</div></div><small class="center">Impact</small><div class="row severityKey">${[
        ...levels,
      ]
        .reverse()
        .map((k) => badge(k, L(k) + " · " + (a.scales?.[k] || "")))
        .join("")}</div>`,
    )}
 ${box(
   t("Severity distribution", "Répartition par gravité"),
   `<div class="bars">${levels
     .map((k) => {
       const count = scores.filter((x) => x.severity === k).length;
       return `<button data-do="level:${k}"><span>${L(k)} <small>${a.scales?.[k] || ""}</small></span><b>${count}</b><progress class="${k}" max="${scores.length || 1}" value="${count}"></progress></button>`;
     })
     .join(
       "",
     )}</div><div class="row">${["validated", "provisional", "awaiting", "evidence"].map((k) => btn(L(k) + " · " + a.risks.filter((r) => r.validation === k).length, "level:" + k, "mini")).join("")}</div>`,
 )}</div>` +
    hint(
      t(
        "Only scored findings appear in the matrix. Select a cell to filter the register. The project method is independent of regulatory evaluation.",
        "Seuls les constats cotés figurent dans la matrice. Sélectionnez une case pour filtrer le registre. La méthode du projet est indépendante de l’évaluation réglementaire.",
      ),
    ) +
    riskList() +
    (a.rows.length ? btn(t("Export Windows findings · JSON / CSV", "Exporter les constats Windows · JSON / CSV"), "page:9", "primary", 16) : "")
  );
}
function plan() {
  return (
    hint(
      t(
        "Suggested windows are planning guidance. No automatic changes or deadlines. Closure requires auditor notes.",
        "Délais indicatifs pour la planification. Aucun changement ni délai imposé. Une note est obligatoire pour clôturer.",
      ),
    ) +
    riskList() +
    historyBox()
  );
}
let asc = false;
function riskTable() {
  const stage = $("#stage")?.value;
  const list = a.risks.filter(
    (r) =>
      (!stage || r.progress === stage) &&
      (!cell || r.likelihood + "-" + r.impact === cell) &&
      (!level || [r.severity, r.validation].includes(level)) &&
      (page !== 7 || r.validation !== "evidence"),
  );
  if (asc) list.sort((x, y) => (x.score || 0) - (y.score || 0));
  let heads = [
    t("Finding", "Constat"),
    t("Score", "Score"),
    t("Status", "État"),
    t("Related controls", "Contrôles liés"),
    t("Action", "Action"),
  ];
  if (page === 7)
    heads = [
      t("Finding", "Constat"),
      t("Priority", "Priorité"),
      t("Owner and target date", "Responsable et échéance"),
      t("Treatment and progress", "Traitement et avancement"),
      t("Action and verification", "Action et vérification"),
      t("Update", "Modifier"),
    ];
  $("#riskRows").innerHTML =
    `<p class="muted">${cell ? cell.replace("-", " × ") + " · " : ""}${list.length} / ${a.risks.length}</p>` +
    table(
      heads,
      list.map((r) => [
        `<b>${esc(r.finding)}</b><small>${r.id} · ${esc(r.assessment)}</small>${riskAnswers(r.id)}`,
        badge(r.severity, L(r.severity) + (r.score ? " · " + r.score : "")) +
          `<small>${esc(r.timeframe)}</small>` + lifeSummary(r.id),
        ...(page === 7
          ? [
              `<b>${esc(r.owner || t("Unassigned", "Non attribué"))}</b><small>${esc(r.target || t("No target date", "Sans échéance"))}</small>`,
            ]
          : []),
        page === 7
          ? badge(r.progress) + `<small>${L(r.treatment)}</small>`
          : badge(r.validation) + `<small>${esc(L(r.status))}</small>`,
        page === 7
          ? `<p>${esc(a.drafts[r.id]?.lifecycle?.plan || r.action)}</p><small>${esc(r.verification)}</small>`
          : esc(refs(r) || "—"),
        btn(
          r.validation === "evidence"
            ? t("Inspect", "Examiner")
            : t("Edit", "Modifier"),
          "edit:" + r.id,
          "mini",
        ),
      ]),
    );
  $("#riskRows")
    .querySelectorAll(".scroll")
    .forEach((scroll) => paginate(scroll));
}
function edit(key) {
  const r = a.risks.find((x) => x.id === key),
    d = a.drafts[key] || {},
    obs = a.rows.find((x) => x.uid === r?.evidence_id);
  const details = key==="new" ? field("title",t("Risk scenario","Scénario de risque"),'required maxlength="400"') :
    r.manual ? `<b>${esc(r.finding)}</b>` :
    `<div class="subtle stack"><b>${esc(r.finding)} · ${esc(L(r.status))}</b><p>${esc(obs.observed || L("missing"))}</p><p>${esc(r.action)}</p><small>${esc(refs(r))} · ${esc(r.assessment)}</small></div>`;
  if (r?.validation === "evidence") {
    modal(
      t("Evidence review", "Revue des preuves"),
      details + hint(esc(r.description)),
      "close",
      t("Done", "Terminer"),
    );
    return;
  }
  const choices = (keys) => keys.map((k) => [k, L(k)]);
  const scale = (labels) => [
    ["", "—"],
    ...labels.map((label, i) => [String(i + 1), i + 1 + " · " + label]),
  ];
  const chance = scale(
    t(
      [
        "Exceptional circumstances",
        "Unlikely",
        "Plausible",
        "Likely",
        "Expected frequently",
      ],
      [
        "Circonstances exceptionnelles",
        "Peu probable",
        "Plausible",
        "Probable",
        "Fréquent",
      ],
    ),
  );
  const harm = scale(
    t(
      [
        "Negligible disruption",
        "Limited local disruption",
        "Workflow interrupted",
        "Major service or data impact",
        "Severe sustained business impact",
      ],
      [
        "Perturbation négligeable",
        "Perturbation locale limitée",
        "Processus interrompu",
        "Service ou données gravement touchés",
        "Conséquences graves et durables",
      ],
    ),
  );
  modal(
    titles()[page] + " · " + (key==="new" ? t("New scenario","Nouveau scénario") : esc(key)),
    details + lifeEditor(d.lifecycle || {},chance,harm) + assistEditor(key)+
      `<div class="form">${select("likelihood", L("likelihood"), chance, String(d.likelihood || ""))}${select("impact", L("impact"), harm, String(d.impact || ""))}<div class="score wide" id="score" aria-live="polite"></div>
 ${area("rationale", L("rationale"), d.rationale)}
 ${select("confidence", L("confidence"), [["","—"],...choices(["observed", "qualified", "limited"])], d.confidence || r?.confidence)}
 ${select("treatment", L("treatment"), choices(["pending_review", "mitigate", "accept", "avoid", "transfer"]), d.treatment)}
 ${field("owner", L("owner"), 'maxlength="400"', d.owner)}${field("target", L("target"), 'type="date"', d.target)}
 ${select("progress", L("progress"), choices(stages), d.progress)}
 ${check("validate", t("Validate risk", "Valider le risque"), d.validation === "validated")}
 ${area("notes", L("notes") + " · " + t("required for closure", "obligatoire pour clôturer"), d.notes)}</div>
 ${key==="new"?"":btn(t("Skip for now", "Passer au suivant"), "skip:" + key, "flat")}`,
    "save",
    t("Save changes", "Enregistrer"),
  );
  $("#modal").dataset.key = key;
  previewEstimate();score();
}
function prepareRiskFromControl(ref) {
  const c=state.catalog.assessment.controls.find(item=>item.ref===ref);
  const decisions=Object.entries(a.answers||{}).filter(([key,d])=>key.endsWith(":"+ref)&&d.final&&["partial","noncompliant"].includes(d.status));
  const evidence=[...new Set(decisions.flatMap(([,d])=>d.evidence||[]))].filter(key=>a.integrity[key]==="ok");
  if(!c||!decisions.length||!evidence.length) throw Error(t("A reviewed finding with intact evidence is required.","Un constat examiné avec des preuves intactes est requis."));
  edit("new");
  const form=$('form[data-action="save"]');
  form.elements.title.value=t("Control gap","Écart de contrôle")+" · "+c.ref+" · "+c.summary[+fr];
  form.elements.life_weakness.value=t("Reviewed control finding","Constat de contrôle examiné")+" · "+decisions.map(([,d])=>d.status).join(", ");
  form.elements.life_plan.value=decisions.map(([,d])=>d.recommendation).find(Boolean)||"";
  for(const input of form.querySelectorAll('[name="life_files"]')) input.checked=evidence.includes(input.value);
  const assetEvidence=Object.entries(a.assets||{}).flatMap(([assetId,asset])=>asset.history.filter(row=>evidence.includes(row.ref)).map(row=>({assetId,row,asset})));
  if(assetEvidence.length===1){
    const {assetId,row,asset}=assetEvidence[0];
    form.elements.life_source.value=assetId+"/"+row.ref;
    form.elements.life_criticality.value=asset.criticality;
  }
  $("#scenario").open=true;
  form.elements.likelihood.value="";
  form.elements.impact.value="";
  form.elements.rationale.value="";
  previewEstimate();score();
}
function score() {
  const f = $("#modal").elements,
    n = Number(f.likelihood.value) * Number(f.impact.value);
  $("#score").className = "score wide " + (n ? classify(n) : "");
  $("#score").innerHTML = n
    ? `<b>${n}</b> / 25 · ${L(classify(n))} · ${!f.rationale.value.trim() ? t("Rationale required", "Justification requise") : L(f.validate.checked ? "validated" : "provisional")}`
    : L("unscored");
  f.notes.required = f.progress.value === "closed";
}
function reportMode(file) {
  return file.path.split("/").at(-2)?.split("-")[0];
}
function files(reportsOnly = false) {
  const rows = [...a.files]
    .reverse()
    .filter((x) => !reportsOnly || x.kind === "report");
  return table(
    [
      t("File", "Fichier"),
      "SHA-256",
      t("Integrity", "Intégrité"),
      t("Actions", "Actions"),
    ],
    rows.map((x) => {
      const report = x.kind === "report";
      const mode = reportMode(x);
      const label = report ? x.name : fileLabel(x.kind);
      const valid = a.integrity[x.key] === "ok";
      const preview = report && x.name.endsWith(".html");
      return [
        `<b>${esc(label)}</b>${report ? badge(mode, disclosure(mode)) : ""}<small>${esc(x.original_name || x.path)}</small><small>${date(x.date)} · ${x.size.toLocaleString(fr ? "fr-FR" : "en-GB")} ${t("bytes", "octets")}</small>` +
          (x.original_name
            ? `<details><summary>${t("Stored file", "Fichier stocké")}</summary>${esc(x.path)}</details>`
            : ""),
        `<code>${esc(x.sha256)}</code><br>` +
          btn(t("Copy SHA-256", "Copier le SHA-256"), "copy:" + x.key, "mini"),
        badge(a.integrity[x.key]),
        valid
          ? `<div class="row">${preview ? btn(t("Preview HTML", "Aperçu HTML"), "preview:" + x.key, "mini") : ""}${btn(t("Download", "Télécharger"), "download:" + x.key, "mini", 16)}</div>`
          : "—",
      ];
    }),
  );
}
// Read the selected report language in an inert template. Rebuild only text
// and structural elements, never scripts, URLs, attributes or form controls.
function previewReport(bytes, file) {
  const reportDocument = new DOMParser().parseFromString(
    new TextDecoder().decode(bytes),
    "text/html",
  );
  const panel = reportDocument.querySelector(
    `main[lang="${fr ? "fr" : "en"}"]`,
  );
  if (!panel)
    throw Error(
      t(
        "Preview unavailable. Download the HTML.",
        "Aperçu indisponible. Téléchargez le HTML.",
      ),
    );
  const allowed = new Set(
    "section article div p h1 h2 h3 h4 strong b small span details summary dl dt dd ul ol li table thead tbody tr td th br code".split(
      " ",
    ),
  );
  function append(parent, node) {
    if (node.nodeType === Node.TEXT_NODE)
      return parent.append(node.textContent);
    if (
      node.nodeType !== Node.ELEMENT_NODE ||
      node.matches("script,style,svg,template,select,input,textarea,[hidden]")
    )
      return;
    const child = document.createElement(
      allowed.has(node.localName) ? node.localName : "span",
    );
    parent.append(child);
    node.childNodes.forEach((item) => append(child, item));
  }
  modal(
    t("HTML preview", "Aperçu HTML"),
    badge(reportMode(file), disclosure(reportMode(file))) +
      hint(
        t(
          "Read-only preview. Download the HTML for interactive controls.",
          "Aperçu en lecture seule. Téléchargez le HTML pour utiliser les commandes interactives.",
        ),
      ) +
      '<div class="preview"></div>',
    "close",
    t("Close preview", "Fermer l’aperçu"),
  );
  panel.childNodes.forEach((item) => append($(".preview"), item));
}
function evidence() {
  return (
    hint(
      t(
        "Unsigned SHA-256 hashes detect changes against saved originals. They cannot establish authenticity. Redaction cannot guarantee anonymity.",
        "Les empreintes SHA-256 non signées détectent les changements sans prouver l’authenticité. Le masquage ne garantit pas l’anonymat.",
      ),
    ) +
    box(
      t("Authorized files", "Fichiers autorisés"),
      upload(
        "attachment",
        t("Add supporting evidence only", "Ajouter une pièce justificative"),
        ".txt,.json,.csv,.pdf",
      ) +
        `<div class="row">${btn(t("Generate manifest", "Générer le manifeste"), "manifest", "primary", 11)}${btn(t("Verify evidence", "Vérifier les preuves"), "verify", "", 14)}${btn(t("Sanitized exports", "Exports masqués"), "page:9")}</div>`,
    ) +
    box(t("Evidence inventory", "Inventaire des preuves"), search() + files())
  );
}
function explainDisclosure() {
  const mode = $("[name=mode]")?.value;
  if (!mode) return;
  const terms = $("[name=terms]");
  terms.closest("label").hidden = mode !== "targeted";
  terms.disabled = mode !== "targeted";
  $("#disclosure").innerHTML = hint(
    {
      strict: t(
        "Sensitive free text is suppressed. Review the result before sharing.",
        "Le texte libre sensible est masqué. Vérifiez le résultat avant diffusion.",
      ),
      targeted: t(
        "Detection rules and your terms mask selected content. Other details can remain identifiable.",
        "Les règles et vos termes masquent certains contenus. Des détails identifiants peuvent subsister.",
      ),
      none: t(
        "Full confidential export. Identifiers and private notes may be included.",
        "Export intégral confidentiel. Les identifiants et les notes privées peuvent être inclus.",
      ),
    }[mode],
    mode !== "strict",
  );
}
const reportModules = ["executive","technical","inventory","mapping","nist","iso27001","risk","remediation","integrity"];
function reports() {
  return (
    box(
      t("New report package", "Nouveau dossier de rapports"),
      (!a.rows.length
        ? hint(
            t(
              "No active Windows results. Available modules can still be exported.",
              "Aucun résultat Windows actif. Les modules disponibles restent exportables.",
            ),
            true,
          )
        : "") +
        `<form class="stack" data-action="report"><div class="form">
 ${field("folder", t("Output subdirectory", "Sous-dossier de sortie"), 'pattern="[A-Za-z0-9_\\-]{1,50}" required', "Reports")}
 ${select("mode", t("Disclosure", "Diffusion"), [
   ["strict", t("Strict redaction", "Masquage strict")],
   ["targeted", t("Targeted redaction", "Masquage ciblé")],
   ["none", t("Full · confidential", "Intégral · confidentiel")],
 ])}
 ${area("terms", t("Targeted terms · one per line", "Termes ciblés · un par ligne"))}</div>
 <div id="disclosure" aria-live="polite"></div>
 ${area("objectives",t("Audit objectives","Objectifs de l’audit"))}
 <h3>${t("Report modules", "Modules du rapport")}</h3><div class="row">${reportModules.map((x,i)=>check(x,t(["Executive summary","Technical assessments","Inventory","ANCS & ISO 27002","NIST CSF 2.0","ISO 27001 references","Risk register","Remediation","Evidence integrity"],["Synthèse","Évaluations techniques","Inventaire","ANCS et ISO 27002","NIST CSF 2.0","Références ISO 27001","Registre des risques","Remédiation","Intégrité des preuves"])[i],x!=="iso27001")).join("")}</div>
 <h3>Formats</h3><div class="row">${["html", "pdf", "json", "csv"].map((x, i) => check(x, ["HTML · EN/FR", "PDF · EN/FR", "JSON", "CSV"][i], true)).join("")}</div>
 ${hint(t("HTML includes both PDFs. The summary includes cross-module priorities. Attachments are excluded. Check redaction before sharing.", "Le HTML inclut les deux PDF. La synthèse regroupe les priorités des modules. Les pièces jointes sont exclues. Vérifiez le masquage avant diffusion."))}
 <button class="primary">${icon(9)}${t("Export report", "Exporter le rapport")}</button></form>`,
    ) + box(t("Report files", "Fichiers de rapport"), files(true))
  );
}
function settings() {
  return (
    box(
      t("Local preferences", "Préférences locales"),
      `<form data-action="settings" class="form">${select(
        "lang",
        t("Language", "Langue"),
        [
          ["en", "English"],
          ["fr", "Français"],
        ],
        state.settings.lang,
      )}
 ${select(
   "source",
   t("Regulatory sources", "Sources réglementaires"),
   [
     [
       "project",
       t(
         "Project sources and owner decisions",
         "Sources du projet et décisions privées",
       ),
     ],
     [
       "private",
       t("Personal copies · draft", "Copies personnelles · brouillons"),
     ],
     ["none", t("Packaged catalog only", "Catalogue intégré seul")],
   ],
   state.settings.source,
 )}
 <button class="primary">${t("Save settings", "Enregistrer")}</button></form>`,
    ) +
    box(
      t("Source management", "Gestion des sources"),
      hint(
        t(
          "Project mode reads docs/sources and its private revision ledger. Personal copies must match the reviewed editions. Review notes never approve a mapping. Use only authorized documents.",
          "Le mode projet lit docs/sources et les décisions privées. Les copies personnelles doivent correspondre aux éditions examinées. Les notes ne valident aucun lien. Utilisez des documents autorisés.",
        ),
      ) +
        (state.catalog.unavailable
          ? hint(
              t(
                "Source unavailable. Using the draft catalog.",
                "Source indisponible. Catalogue provisoire actif.",
              ),
              true,
            )
          : "") +
        Object.keys(state.catalog.sources)
          .map((k) => {
            const status = state.catalog.integrity[k];
            const description =
              status === "ok"
                ? t("SHA-256 matches", "SHA-256 conforme")
                : status === "mismatch"
                  ? t("SHA-256 mismatch", "SHA-256 différent")
                  : state.settings.source === "none"
                    ? t("Local PDF disabled", "PDF local désactivé")
                    : t("PDF unavailable", "PDF indisponible");
            return `<div class="subtle"><div class="between"><b>${fileLabel(k)}</b>${badge(status, description)}</div><details><summary>${t("Expected SHA-256", "SHA-256 attendu")}</summary><code>${esc(state.catalog.expected[k])}</code></details></div>`;
          })
          .join("") +
        (a
          ? `<div class="form">${upload("ancs", "ANCS v3.1", ".pdf")}${upload("iso", "ISO/IEC 27001:2022", ".pdf")}</div>`
          : t(
              "Open an audit to import sources.",
              "Ouvrez un audit pour importer des sources.",
            )),
    ) +
    box(
      t("Local backups", "Sauvegardes locales"),
      hint(
        t(
          "Copies include confidential audit files. Restore merges saved sessions and replaces matching audit state. Back up current work first.",
          "Les copies contiennent des données confidentielles. La restauration fusionne les sessions et remplace les états correspondants. Sauvegardez votre travail actuel.",
        ),
        true,
      ) +
        btn(
          t("Back up workspace", "Sauvegarder l’espace de travail"),
          "backup",
          "primary",
          8,
        ) +
        table(
          ["ID", "Date", ""],
          state.backups.map((b) => [
            b.key.slice(0, 10),
            date(b.date),
            btn(t("Restore", "Restaurer"), "restore:" + b.key, "mini"),
          ]),
        ),
    ) +
    btn(
      t("Stop local application", "Arrêter l’application"),
      "shutdown",
      "danger",
      19,
    )
  );
}
function paginate(scroll, index = 0) {
  const query =
    scroll
      .closest(".card")
      ?.querySelector("input[type=search]")
      ?.value.trim()
      .toLowerCase() || "";
  const rows = [...scroll.querySelectorAll("tbody tr")];
  const status = scroll.closest(".card")?.querySelector("[name=mapStatus]")?.value || "";
  const card = scroll.closest(".card");
  const framework = card?.querySelector("[name=mapFramework]")?.value || "";
  const source = card?.querySelector("[name=mapSource]")?.value || "";
  const availability = card?.querySelector("[name=mapAvailability]")?.value || "";
  const mapping = card?.querySelector("[name=mapType]")?.value || "";
  const category = card?.querySelector("[name=mapCategory]")?.value || "";
  const matches = rows.filter(
    (row) => (!query || row.textContent.toLowerCase().includes(query))
      && (!status || row.dataset.status === status)
      && (!framework || row.dataset.framework.split(",").includes(framework))
      && (!source || row.dataset.source === source)
      && (!availability || row.dataset.availability === availability)
      && (!mapping || row.dataset.mapping.split(",").includes(mapping))
      && (!category || row.dataset.category === category),
  );
  const size = 10,
    start = index * size;
  const visible = new Set(matches.slice(start, start + size));
  const count = scroll.closest("#riskRows")?.querySelector(".muted");
  if (count) count.textContent = (cell ? cell.replace("-", " × ")+" · " : "")+matches.length+" / "+a.risks.length;
  rows.forEach((row) => (row.hidden = !visible.has(row)));
  scroll.scrollTop = 0;
  const pager = scroll.nextElementSibling;
  pager.hidden = matches.length <= size && !query;
  pager.dataset.index = index;
  pager.innerHTML = `<small role="status">${matches.length ? start + 1 + "–" + (start + visible.size) + " / " + matches.length : t("No matches", "Aucun résultat")}</small>`;
  if (matches.length > size) {
    pager.innerHTML += `<div class="row"><button type="button" class="mini" data-step="-1" ${index ? "" : "disabled"}>${t("Previous", "Précédent")}</button><button type="button" class="mini" data-step="1" ${start + size >= matches.length ? "disabled" : ""}>${t("Next", "Suivant")}</button></div>`;
  }
}
function filterRows() {
  all("main .scroll").forEach((scroll) => paginate(scroll));
}
async function filePayload(role, file) {
  if (
    !file ||
    file.size > 12000000 ||
    (!file.name.toLowerCase().endsWith(".pdf") && file.size > 2000000)
  )
    throw Error(
      t(
        "Invalid size. Limit 2 MB or 12 MB for PDFs.",
        "Taille invalide. Limite de 2 Mo ou 12 Mo pour un PDF.",
      ),
    );
  const body = new Uint8Array(await file.arrayBuffer());
  let text = "";
  for (let i = 0; i < body.length; i += 16384)
    text += String.fromCharCode(...body.subarray(i, i + 16384));
  return {
    role,
    name: file.name,
    content: btoa(text),
    encoding: $("[name=encoding]")?.value || "auto",
  };
}
async function importFile(role, file) {
  if (!allowDiscard($('main form'))) return;
  const payload = await filePayload(role, file);
  if (role === "nmap") {
    if (!$("#permitXML").checked)
      throw Error(
        t(
          "Confirm permission to import this report.",
          "Confirmez l’autorisation d’importer ce rapport.",
        ),
      );
    await api("network_import", {
      authorized: true,
      scope: $("[name=xmlScope]").value,
      report: payload,
    });
    draw();
    notify(
      t("XML observations imported", "Observations XML importées") +
        " · " +
        a.files.at(-1).count +
        " · " +
        titles()[12] +
        " · " +
        assetList().length,
    );
    return;
  } else await api("upload", payload);
  draw();
  notify(
    ["ancs", "iso"].includes(role) && state.settings.source !== "private"
      ? t(
          "PDF stored. Select personal copies to use it.",
          "PDF enregistré. Sélectionnez les copies personnelles pour l’utiliser.",
        )
      : t("File saved locally.", "Fichier enregistré localement."),
  );
}
function loading(message = t("Working…", "Traitement…")) {
  const bar = $("#loading");
  bar.innerHTML = `<progress aria-label="${esc(message)}"></progress>${esc(message)}`;
  bar.hidden = false;
}
async function run(fn) {
  if (running) return;
  running = true;
  document.body.classList.add("busy");
  try {
    await fn();
  } catch (err) {
    let msg =
      err.message ||
      t("Local service unavailable.", "Service local indisponible.");
    if ($("dialog")?.open) $("#msg").textContent = msg;
    else notify(msg, "error");
  } finally {
    if ($("#loading")) $("#loading").hidden = true;
    running = false;
    document.body.classList.remove("busy");
  }
}
async function click(action) {
  const command = action.split(":")[0];
  if (["close", "skip"].includes(command) && !allowDiscard($("dialog[open] form"))) return;
  if ((["page", "new", "open", "lang", "restore", "backup", "shutdown", "verify"].includes(command)
      || /^guide:(open|step):/.test(action)) && !allowDiscard($("main form"))) {
    $("#auditSwitch").value = a?.id || "";
    return;
  }
 if(page===0&&action.startsWith("level:"))draw(6);
 if(action==="useEstimate")return previewEstimate(true);
 if(action.startsWith("outcome:")) return csEdit(action.slice(8));
 if(action.startsWith("cs:")){draw(14);$('#csFilters [name=category]').value=action.slice(3);return csRows()}
  const [op, k] = action.split(":");
  if(op==="guide")return guideClick(action);
  if (op === "question") {
    const [, sub, value] = action.split(":");
    if (sub === "group") return openGroupReview();
    if (sub === "template") return downloadQuestionnaireTemplate(value);
    return openQuestion(k);
  }
  if (op === "page") {

    cell = level = "";
    draw(+k);
    window.scrollTo(0, 0);
    return;
  }
  if (op === "menu") return $("#rail").classList.toggle("show");
  if (op === "close") return $("dialog").close();
  if (op === "snapshot") {
    const preview = await api("local_preview");
    reviewLocal(preview);
    return;
  }
  if (op === "annotate") return editAsset(k);
  if (op === "new") return create();
  if (op === "open") {
    await api("open", {}, k);
    draw(0);
    return;
  }
  if (op === "lang") {
    await api("settings", { ...state.settings, lang: fr ? "en" : "fr" });
    draw();
    return;
  }
  if (op === "framework") {
    framework = k;
    draw();
    return;
  }
  if (op === "toggle") {
    let boxes = all(".checkgrid input");
    const on = !boxes.every((e) => e.checked);
    boxes.forEach((e) => (e.checked = on));
    updateChecks();
    return;
  }
  if (op === "scan" || op === "resume") {
    const list = all(".checkgrid input:checked")
      .map((i) => i.name)
      .filter(
        (k) =>
          op === "scan" ||
          !a.rows.some((row) => row.provider === "native" && row.control === k),
      );
    if (!list.length)
      throw Error(t("Select at least one check.", "Choisissez un contrôle."));
    if (
      op === "scan" &&
      a.native &&
      !confirm(
        t(
          "Start a new run and retain the old evidence?",
          "Nouvelle collecte en conservant les preuves précédentes ?",
        ),
      )
    )
      return;
    try {
      for (const [i, code] of list.entries()) {
        $("#progress").innerHTML =
          `<b>${i + 1} / ${list.length} · ${esc(state.checks[code])}</b><progress max="${list.length}" value="${i}"></progress>`;
        await api("scan", { code, new: op === "scan" && i === 0 });
      }
    } finally {
      draw();
    }
    notify(
      t("Checks completed", "Contrôles terminés") +
        " · " +
        list.length +
        " / " +
        list.length,
    );
    return;
  }
  if (op === "combine") {
    await api("combine", { pin: $("[name=pin]").value.trim().toLowerCase() });
    draw(0);
    notify(
      t(
        "Scope validated. Evidence combined.",
        "Périmètre validé. Preuves rapprochées.",
      ),
    );
    return;
  }
  if (op === "note") {
    modal(
      t("Mapping review", "Revue de correspondance") + " · " + esc(k),
      area(
        "note",
        t("Review note only", "Note de revue uniquement"),
        a.reviews[k],
      ),
      "note",
      t("Save review note", "Enregistrer la note"),
    );
    $("#modal").dataset.key = k;
    return;
  }
  if (op === "edit") return edit(k);
  if (op === "scenario") return edit("new");
  if (op === "matrix") return matrixEditor();
  if (op === "skip") {
    let list = a.risks.filter((r) => r.validation !== "evidence"),
      next = list.findIndex((r) => r.id === k) + 1;
    if (next < list.length) edit(list[next].id);
    else $("dialog").close();
    return;
  }
  if (["cell", "level", "clear", "sort"].includes(op)) {
    if (op === "sort") asc = !asc;
    else {
      cell = op === "cell" ? k : "";
      level = op === "level" ? k : "";
      $("#severity").value = level;
      if (op === "clear" && $("#stage")) $("#stage").value = "";
      $("input[type=search]").value = "";
      all("[data-do^='cell:']").forEach((b) =>
        b.classList.toggle("sel", b.dataset.do === "cell:" + cell),
      );
    }
    riskTable();
    $("#riskRows").scrollIntoView({ block: "nearest" });
    return;
  }
  if (op === "copy") {
    try {
      await navigator.clipboard.writeText(
        a.files.find((x) => x.key === k).sha256,
      );
    } catch {
      return notify(
        t(
          "Clipboard unavailable. Select the hash to copy it manually.",
          "Presse-papiers indisponible. Sélectionnez l’empreinte pour la copier.",
        ),
        "warning",
      );
    }
    notify(t("Saved SHA-256 copied.", "Empreinte SHA-256 enregistrée copiée."));
    return;
  }
  if (["download", "preview", "inventory_export"].includes(op)) {
    const ref = a.files.find((x) => x.key === k);
    if (
      op === "preview" &&
      (ref.kind !== "report" || !ref.name.endsWith(".html"))
    )
      return;
    const file =
      op === "inventory_export"
        ? await api(op, { format: k, mode: $("[name=assetMode]").value })
        : await api("download", { key: k });
    const bytes = Uint8Array.from(atob(file.body), (ch) => ch.charCodeAt(0));
    if (op === "preview") return previewReport(bytes, ref);
    const url = URL.createObjectURL(
      new Blob([bytes], {
        type: "application/octet-stream",
      }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = file.name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    return;
  }
  if (
    op === "backup" &&
    !confirm(
      t(
        "Back up all local audits, settings and referenced files? This copy contains confidential evidence.",
        "Sauvegarder les audits locaux, les paramètres et les fichiers référencés ? Cette copie contient des preuves confidentielles.",
      ),
    )
  )
    return;
  if (op === "restore" || op === "delete") {
    const id = k || a.id;
    modal(
      op === "restore"
        ? t("Restore backup", "Restaurer la sauvegarde")
        : t(
            "Delete audit and original files",
            "Supprimer l’audit et ses originaux",
          ),
      (op === "restore"
        ? hint(
            date(state.backups.find((b) => b.key === id).date) +
              " · " +
              t(
                "Matching audit data and settings will be replaced. Unrelated audits stay intact. Back up recent changes first.",
                "Les audits correspondants et les paramètres seront remplacés. Les autres audits seront conservés. Sauvegardez les modifications récentes.",
              ),
            true,
          )
        : hint(
            esc(a.info.organization) +
              " · " +
              esc(a.info.asset) +
              " · " +
              t(
                "This permanently deletes the audit and working files.",
                "L’audit et ses fichiers de travail seront supprimés définitivement.",
              ),
            true,
          )) +
        hint(
          t(
            "Type the full identifier to confirm. Backups are retained.",
            "Saisissez l’identifiant complet pour confirmer. Les sauvegardes sont conservées.",
          ),
          true,
        ) +
        `<code>${id}</code>` +
        field("confirm", t("Confirmation", "Confirmation"), "required"),
      op,
      op === "restore"
        ? t("Restore backup", "Restaurer la sauvegarde")
        : t("Delete audit", "Supprimer l’audit"),
    );
    $("#modal").dataset.key = id;
    return;
  }
  if (op === "shutdown") {
    if (
      confirm(
        t("Stop the local application?", "Arrêter l’application locale ?"),
      )
    ) {
      await api("shutdown");
      sessionStorage.clear();
      document.body.textContent = t(
        "Workspace closed. You can close this tab.",
        "Application arrêtée. Fermez cet onglet.",
      );
    }
    return;
  }
  await api(op);
  draw();
  if (op === "backup")
    return notify(
      t("Workspace backup completed.", "Sauvegarde de l’espace terminée."),
    );
  if (op === "verify" && Object.values(a.integrity).some((v) => v !== "ok"))
    return notify(
      t(
        "Missing or changed files. Review the integrity column.",
        "Fichiers absents ou modifiés. Consultez la colonne Intégrité.",
      ),
      "warning",
    );
  notify(
    op === "verify"
      ? t("Integrity results updated.", "Résultats d’intégrité actualisés.")
      : t("Saved locally.", "Enregistré localement."),
  );
}
async function submit(f) {
  const op = f.dataset.action,
    obj = Object.fromEntries(new FormData(f)),
    key = f.dataset.key;
  let data = obj;
 if(op==="profile"){
 obj.due ||= null;
 if(obj.ref==="ID.AM-03"&&!obj.flow_file&&(["partial","met"].includes(obj.status)||Object.keys(obj).some(k=>k.startsWith("link_network/")||a.files.some(f=>["local","nmap"].includes(f.kind)&&k==="link_file/"+f.key))))throw Error(t("Select separate evidence of authorized communications and data flows under Evidence references.","Sélectionnez une preuve distincte des communications et flux autorisés dans Références de preuves."));
 obj.links=Object.keys(obj).filter(k=>k.startsWith("link_")).map(k=>{delete obj[k];return k.slice(5)});
 }
  if(op==="guideScope"||op==="guideSkip")return guideSubmit(f,obj);
  if (op === "answer") return saveAnswer(f);
  if (op === "answerGroup") return saveAnswerGroup(f);
  if (op === "close") { if (allowDiscard(f)) $("dialog").close(); return; }
  if (op === "local_snapshot") {
    data = { authorized: !!obj.authorized, preview: key };
    $("#msg").className = "muted";
    $("#msg").textContent = t(
      "Checking settings and saving this PC…",
      "Vérification et enregistrement du poste…",
    );
    try {
      await api(op, data);
    } catch (error) {
      $("#msg").className = "error";
      throw error;
    }
    $("dialog").close();
    draw();
    notify(
      t(
        "Local PC saved to inventory. No other devices contacted.",
        "Poste enregistré dans l’inventaire. Aucun autre appareil contacté.",
      ),
    );
    return;
  }
  if (op === "asset_edit") data = { ...obj, asset: key };
  if (op === "create")
    data = {
      ...obj,
      simulated: obj.simulated === "yes",
      authorized: !!obj.authorized,
    };
  if (op === "matrix") data = {thresholds:["medium","high","critical"].map(k=>Number(obj[k]))};
  if (op === "save") {
    if (obj.validate && !(obj.likelihood && obj.impact && obj.rationale.trim()))
      throw Error(
        t(
          "Both scores and the rationale are required for validation.",
          "La validation exige deux notes et une justification.",
        ),
      );
    const title = obj.title;
    delete obj.title;
    const factors=readFactors(obj);
    if(factors&&factors.decision!=="review"&&!factors.reason?.trim())throw Error(t("Explain your decision.","Justifiez la décision."));
    const lifecycle = readLifecycle(obj,f);
    const draft = {
      ...obj,
      lifecycle,
      confidence: obj.confidence || null,
      validation: obj.validate ? "validated" : "provisional",
      likelihood: +obj.likelihood || null,
      impact: +obj.impact || null,
    };
    delete draft.validate;
    for (const k of ["owner", "notes", "target", "rationale"])
      draft[k] = draft[k]?.trim() || null;
    data = { risk: key, draft, title, factors };
  }
  if (op === "note") data = { mapping: key, note: obj.note };
  if (op === "restore" || op === "delete") data = { key, confirm: obj.confirm };
  if (op === "report")
    data = {
      folder: obj.folder,
      mode: obj.mode,
      terms: (obj.terms || "")
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean),
      objectives: obj.objectives.trim() || null,
      sections: reportModules.filter((x) => obj[x]),
      formats: ["html", "pdf", "json", "csv"].filter((x) => obj[x]),
    };
  await api(op, data);
  $("dialog").close();
  if(op==="create"&&page===15)await api("guide",{step:1});
  draw(op==="create"&&page===15?15:["create", "delete", "restore"].includes(op) ? 0 : page);
  notify(
    {
      report: t("Report package generated.", "Dossier de rapports généré."),
      restore: t(
        "Backup restored. Open the audit to review it.",
        "Sauvegarde restaurée. Ouvrez l’audit pour le consulter.",
      ),
      delete: t(
        "Audit deleted. Backups retained.",
        "Audit supprimé. Sauvegardes conservées.",
      ),
      note: t(
        "Review note saved. Approval unchanged.",
        "Note enregistrée. Approbation inchangée.",
      ),
    }[op] || t("Saved locally.", "Enregistré localement."),
  );
}
document.addEventListener("click", (e) => {
  const qpage = e.target.closest("[data-qpage]");
  if (qpage) {
    questionPage = Math.max(0, questionPage + Number(qpage.dataset.qpage));
    return filterQuestions();
  }
  if (!e.target.closest("aside,.menu")) $("#rail").classList.remove("show");
  const step = e.target.closest("[data-step]");
  if (step) {
    const pager = step.closest(".pager");
    paginate(
      pager.previousElementSibling,
      Number(pager.dataset.index) + Number(step.dataset.step),
    );
    pager.previousElementSibling.scrollIntoView({ block: "nearest" });
    pager.previousElementSibling.focus({ preventScroll: true });
    return;
  }
  const sort = e.target.closest("[data-sort]");
  if (sort) {
    const scroll = sort.closest(".scroll"), body = scroll.querySelector("tbody");
    const direction = sort.dataset.direction === "asc" ? "desc" : "asc";
    sort.dataset.direction = direction;
    [...body.rows].sort((x,y) => {
      const a=x.cells[Number(sort.dataset.sort)]?.textContent.trim().toLowerCase()||"";
      const b=y.cells[Number(sort.dataset.sort)]?.textContent.trim().toLowerCase()||"";
      return a.localeCompare(b, undefined, {numeric:true}) * (direction === "asc" ? 1 : -1);
    }).forEach(row=>body.append(row));
    paginate(scroll);
    return;
  }
  let btn = e.target.closest("[data-do]");
  if (btn) run(() => click(btn.dataset.do));
});
document.addEventListener("submit", (e) => {
  e.preventDefault();
  run(() => submit(e.target));
});
document.addEventListener("input", (e) => {
  if (e.target.closest('[data-action="answer"]')) $("#msg").textContent = "";
  if (e.target.closest("#questionFilters")) {
    questionPage = 0;
    return filterQuestions();
  }
  if (e.target.id === "controlQuery") return renderControls();
  if (e.target.type === "search")
    e.target
      .closest(".card")
      .querySelectorAll(".scroll")
      .forEach((scroll) => paginate(scroll));
  if (e.target.name === "pin") pairingStatus();
  if (e.target.closest('[data-action="save"]')) {
    previewEstimate();
    if(e.target.name.startsWith("factor_")||e.target.name.startsWith("life_")||["likelihood", "impact", "rationale"].includes(e.target.name))
      $("#modal").elements.validate.checked = false;
    score();
  }
});
document.addEventListener("change", (e) => {
  const el = e.target;
  if (["qFramework", "qQueue", "qGroup", "qStatus"].includes(el.name)) {
    questionPage = 0;
    return filterQuestions();
  }
  if (el.name === "qImport" && el.files[0]) return run(() => importQuestionnaire(el.files[0]));
  if (el.name === "qDocument" && el.files[0]) return run(() => importPolicyDocument(el.files[0]));
  if (["mapStatus", "mapFramework", "mapSource", "mapAvailability", "mapType", "mapCategory"].includes(el.name)) return paginate(el.closest(".card").querySelector(".scroll"), 0);
  if (el.id === "controlCategory") return renderControls();
  if (el.closest(".checkgrid")) updateChecks();
  if (el.id === "auditSwitch" && el.value) run(() => click((page===15?"guide:open:":"open:") + el.value));
  if (el.name === "criticalityFilter" || el.name === "sourceFilter")
    renderAssets();
  if (el.name === "mode") explainDisclosure();
  if (el.id === "stage") riskTable();
  if (el.id === "severity") run(() => click("level:" + el.value));
  if (el.dataset.import) run(() => importFile(el.dataset.import, el.files[0]));
});
for (const event of ["dragover", "dragleave", "drop"])
  document.addEventListener(event, (e) => {
    e.preventDefault();
    let el = e.target.closest(".drop");
    if (!el) return;
    el.classList.toggle("over", event === "dragover");
    if (event === "drop" && e.dataTransfer.files.length !== 1)
      return notify(
        t("Drop one file at a time.", "Déposez un seul fichier à la fois."),
        "warning",
      );
    if (event === "drop")
      run(() => importFile(el.dataset.role, e.dataTransfer.files[0]));
  });
run(async () => {
  await api("list");
  draw();
});
