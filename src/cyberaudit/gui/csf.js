"use strict";
const localPair = (x) => x[Number(fr)];
function csLabel(k) {
  return (
    {
      pending: t("Unreviewed", "À examiner"),
      partial: t("Partial", "Partiel"),
      met: t("Achieved", "Atteint"),
      absent: t("Absent", "Absent"),
      na: t("Out of scope", "Hors périmètre"),
      unknown: t("To compare", "À comparer"),
      gap: t("Gap", "Écart"),
      aligned: t("Aligned", "Aligné"),
      high: t("High", "Haute"),
      medium: t("Medium", "Moyenne"),
      low: t("Low", "Faible"),
      direct: t("Direct", "Directe"),
      conditional: t("Conditional", "Conditionnelle"),
      supporting: t("Supporting", "Complémentaire"),
    }[k] || "—"
  );
}
const csChoices = (keys) => keys.split(",").map((k) => [k, csLabel(k)]);
const statuses = "pending,partial,met,absent,na";
function csSummary() {
  const { functions, core } = state.csf,
    p = a.profiles || {};
  return box(
    "NIST CSF 2.0 · " + t("Reviewed", "Examinés"),
    '<div class="row">' +
      Object.entries(functions)
        .map(([id, name]) => {
          const ids = Object.keys(core).filter((k) => k.startsWith(id));
          return btn(
            id +
              " · " +
              localPair(name) +
              " " +
              ids.filter((k) => p[k] && p[k].status !== "pending").length +
              "/" +
              ids.length,
            "cs:" + id,
          );
        })
        .join("") +
      "</div>",
  );
}
function csPage() {
  const cats = [
    ...new Set(Object.keys(state.csf.core).map((k) => k.split("-")[0])),
  ];
  return (
    csSummary() +
    box(
      t("Current state / Target state", "État actuel / État cible"),
      '<div class="row" id="csFilters">' +
        field("query", t("Search", "Rechercher")) +
        select("category", t("Category", "Catégorie"), [
          ["", "—"],
          ...[...Object.keys(state.csf.functions), ...cats].map((k) => [k, k]),
        ]) +
        select("status", t("Status", "État"), [
          ["", "—"],
          ...csChoices(statuses + ",gap,aligned"),
        ]) +
        '</div><div id="csRows" class="stack"></div>',
    )
  );
}
function csRows() {
  const q = (k) => $("#csFilters [name=" + k + "]").value;
  $("#csRows").innerHTML =
    Object.entries(state.csf.core)
      .map(([id, item]) => {
        const p = a.profiles?.[id] || item,
          title = localPair(item.topic);
        if (
          !id.startsWith(q("category")) ||
          (q("status") && ![p.status, p.comparison].includes(q("status"))) ||
          !(
            id +
            " " +
            title +
            " " +
            localPair(item.explanation) +
            " " +
            [p.owner, p.scope, p.current, p.target, p.improvement].join(" ")
          )
            .toLowerCase()
            .includes(q("query").toLowerCase())
        )
          return "";
        return (
          '<div class="between csLine">' +
          btn(id + " · " + title, "outcome:" + id, "flat") +
          "<span>" +
          csLabel(p.status) +
          (p.current || p.target
            ? " · " +
              esc(p.current || "—") +
              " → " +
              esc(p.target || "—") +
              " · " +
              csLabel(p.comparison)
            : "") +
          (p.evidence?.some((k) => a.integrity[k] !== "ok")
            ? t(" · Verify evidence", " · Vérifier les preuves")
            : "") +
          "</span></div>"
        );
      })
      .join("") || t("No matches", "Aucun résultat");
}
function csEdit(id) {
  const { core, options, routes } = state.csf,
    item = core[id],
    p = a.profiles?.[id] || item;
  let links = "";
  for (const [key, files] of Object.entries(options)) {
    const [src, k] = key.split("/"),
      r = routes[src];
    if (r && r[0] !== id) continue;
    const note = r
      ? csLabel(r[1]) + " · " + r[fr ? 4 : 2] + " · " + r[fr ? 5 : 3]
      : "";
    const record =
      src === "risk"
        ? a.risks.find((x) => x.id === k)?.finding
        : src === "asset"
          ? a.assets[k]?.device
          : a.answers?.[src]?.status;
    const label = files
      .map((f) => a.files.find((v) => v.key === f)?.name || f)
      .join(", ");
    links += check(
      "link_" + key,
      [src, record || k.slice(0, 10), label, note].filter(Boolean).join(" · "),
      p.links?.includes(key) || (page===15&&!a.profiles?.[id]&&state.guided.links["nist:"+id]?.includes(key)),
    );
  }
  modal(
    id + " · " + esc(localPair(item.topic)),
    hint(
      esc(localPair(item.explanation)) +
        ".<br>" +
        esc(localPair(item.questions)) +
        "<br>" +
        esc(localPair(item.evidence)),
    ) +
      "<small>" +
      esc(item.source) +
      '</small><input type="hidden" name="ref" value="' +
      id +
      '"><div class="form">' +
      field("scope", t("Scope", "Périmètre"), "required", p.scope) +
      select("status", t("Status", "État"), csChoices(statuses), p.status) +
      area(
        "current",
        t("Current state and rationale", "État actuel et justification"),
        p.current,
      ) +
      area("target", t("Target state", "État cible"), p.target) +
      select(
        "comparison",
        t("Security gaps", "Écarts de sécurité"),
        csChoices("unknown,gap,aligned"),
        p.comparison,
      ) +
      select(
        "priority",
        t("Priority", "Priorité"),
        csChoices(",low,medium,high"),
        p.priority,
      ) +
      field("owner", t("Owner", "Responsable"), "", p.owner) +
      field("due", t("Due date", "Échéance"), 'type="date"', p.due) +
      area(
        "improvement",
        t("Recommended action", "Action recommandée"),
        p.improvement,
      ) +
      (p.comparison === "gap"
        ? hint(
            t("Suggested action · ", "Action proposée · ") +
              esc(localPair(item.explanation)),
          )
        : "") +
      "</div>" +
      "<details><summary>" +
      t("Evidence references", "Références de preuves") +
      "</summary>" +
      hint(
        t(
          "Check scope before reuse. Links do not prove compliance.",
          "Vérifiez le périmètre. Un lien ne prouve pas la conformité.",
        ),
      ) +
      (id === "ID.AM-03"
        ? select(
            "flow_file",
            t(
              "Separate evidence of authorized network communications and data flows",
              "Preuve distincte des communications réseau et des flux de données autorisés",
            ),
            [
              ["", "—"],
              ...a.files
                .filter(
                  (f) => f.kind === "attachment" && a.integrity[f.key] === "ok",
                )
                .map((f) => [f.key, f.name]),
            ],
            p.flow_file,
          )
        : "") +
      links +
      (p.links || [])
        .filter((k) => !(k in options))
        .map((k) =>
          hint(
            esc(k) +
              t(
                " unavailable. Saving removes this link.",
                " indisponible. Enregistrer supprime ce lien.",
              ),
            true,
          ),
        )
        .join("") +
      "</details>",
    "profile",
    t("Save changes", "Enregistrer"),
  );
}
document.addEventListener("input", (e) => {
  if (e.target.closest("#csFilters")) csRows();
});

function factors() {
  return {
    exposure: t("E · Confirmed exposure", "E · Exposition confirmée"),
    weakness: t("W · Observed weakness", "W · Faiblesse observée"),
    controls: t("C · Control strength", "C · Efficacité des mesures"),
    threat: t("T · Threat pressure", "T · Menace"),
    sensitivity: t("S · Data sensitivity", "S · Sensibilité"),
    consequences: t("B · Business impact", "B · Impact métier"),
    weight: t("w · Threat weight", "w · Poids de la menace"),
  };
}
function assistEditor(id) {
  const d = a.suggestions?.[id]?.inputs || {};
  return (
    '<details id="assist"><summary>' +
    t("Suggested risk", "Risque suggéré") +
    "</summary>" +
    hint(
      t(
        "Rate confirmed facts from 1 (low) to 5 (high). Document context and exposure above. A visible service alone does not confirm exposure.",
        "Notez les faits confirmés de 1 (faible) à 5 (fort). Décrivez le contexte et l’exposition plus haut. Un service visible ne suffit pas.",
      ),
    ) +
    '<div class="form">' +
    Object.entries(factors())
      .map(([k, name]) =>
        select(
          "factor_" + k,
          name,
          [
            ...(k === "weight" ? [] : [["", "—"]]),
            ...["1", "2", "3", "4", "5"].map((x) => [x, x]),
          ],
          String(d[k] || (k === "weight" ? 1 : "")),
        ),
      )
      .join("") +
    "</div>" +
    '<div id="estimate" aria-live="polite"></div>' +
    btn(t("Use suggestion", "Utiliser la suggestion"), "useEstimate") +
    select(
      "factor_decision",
      t("Decision", "Décision"),
      [
        ["review", t("Review", "À examiner")],
        ["apply", t("Use values", "Retenir les notes")],
        ["modify", t("Override", "Modifier")],
        ["reject", t("Reject", "Rejeter")],
      ],
      d.decision,
    ) +
    area(
      "factor_reason",
      t("Decision reason", "Motif de la décision"),
      d.reason,
    ) +
    "</details>"
  );
}
function readFactors(obj) {
  const values = {};
  for (const key of Object.keys(obj))
    if (key.startsWith("factor_")) {
      const k = key.slice(7);
      values[k] =
        k === "weight" && !obj[key]
          ? 1
          : obj[key]
            ? k in factors()
              ? Number(obj[key])
              : obj[key]
            : null;
      delete obj[key];
    }
  return Object.keys(factors()).some((k) => k !== "weight" && values[k]) ||
    values.decision !== "review" ||
    values.reason
    ? values
    : null;
}
function previewEstimate(use = false) {
  const form = $("#modal"),
    v = Object.fromEntries(new FormData(form)),
    labels = factors();
  const d = readFactors(v) || {},
    [asset, obs] = v.life_source.split("/");
  const importance = { low: 1, medium: 3, high: 4, critical: 5 },
    A =
      importance[v.life_criticality] ||
      importance[a.assets?.[asset]?.criticality];
  const missing = Object.keys(labels)
    .filter((k) => !d[k] && k !== "weight")
    .map((k) => labels[k]);
  for (const k of [
    "context",
    "information",
    "threat",
    "weakness",
    "controls",
    "consequences",
  ])
    if (!v["life_" + k]?.trim())
      missing.push(
        form.elements["life_" + k].closest("label").firstChild.textContent,
      );
  if (!A) missing.push(t("Asset importance", "Importance de l’actif"));
  const files = [obs, ...new FormData(form).getAll("life_files")].filter(
    Boolean,
  );
  if (!files.length || files.some((k) => a.integrity[k] !== "ok"))
    missing.push(t("Verified evidence", "Preuves vérifiées"));
  const out = $("#estimate");
  form.querySelector('[data-do="useEstimate"]').disabled = missing.length > 0;
  if (missing.length) {
    out.textContent =
      t("Limited confidence · Missing ", "Confiance limitée · À compléter ") +
      missing.join(", ");
    return;
  }
  const l = Math.round(
      (d.exposure + d.weakness + 6 - d.controls + d.weight * d.threat) /
        (3 + d.weight),
    ),
    i = Math.max(A, d.sensitivity, d.consequences);
  out.innerHTML = hint(
    t("Suggested", "Suggestion") +
      " · " +
      L("likelihood") +
      " " +
      l +
      " × Impact " +
      i +
      " = " +
      l * i +
      " · " +
      L(classify(l * i)) +
      " · " +
      t("Qualified confidence", "Confiance sous réserve") +
      "<br>A = " +
      A +
      " · L = (E + W + 6 − C + w × T) / (3 + w) · I = max(A,S,B)<br>" +
      files.map((k) => esc(a.files.find((f) => f.key === k)?.name)).join(", "),
  );
  if (use) {
    const f = form.elements;
    f.likelihood.value = l;
    f.impact.value = i;
    f.validate.checked = false;
    f.factor_decision.value = "apply";
    score();
  }
}

function csOverview() {
  const records = Object.entries(a.profiles || {}),
    gaps = records
      .filter(([, p]) => p.comparison === "gap")
      .sort(
        ([, x], [, y]) =>
          ["high", "medium", "low", ""].indexOf(x.priority) -
          ["high", "medium", "low", ""].indexOf(y.priority),
      );
  const risk = a.risks.filter((r) => r.validation !== "evidence");
  return (
    csSummary() +
    box(
      t("Security gaps", "Écarts de sécurité"),
      '<div class="row">' +
        btn(
          t("Targets", "Cibles") +
            " · " +
            records.filter(([, p]) => p.target).length,
          "page:14",
        ) +
        btn(t("Gaps", "Écarts") + " · " + gaps.length, "page:14") +
        btn(t("Assets", "Actifs") + " · " + assetList().length, "page:12") +
        btn(
          t("Closed", "Clôturés") +
            " · " +
            risk.filter((r) => r.progress === "closed").length +
            "/" +
            risk.length,
          "page:7",
        ) +
        "</div>" +
        gaps
          .slice(0, 3)
          .map(([id, p]) =>
            btn(
              id +
                " · " +
                csLabel(p.priority) +
                " · " +
                p.current +
                " → " +
                p.target,
              "outcome:" + id,
              "flat",
            ),
          )
          .join("") +
        '<div class="row">' +
        levels
          .map((k) =>
            btn(
              L(k) + " · " + risk.filter((r) => r.severity === k).length,
              "level:" + k,
              "mini",
            ),
          )
          .join("") +
        "</div>",
    )
  );
}

function suggestionHistory(s) {
  if (!s) return "";
  const decisions = {
    review: t("Review", "À examiner"),
    apply: t("Used", "Retenu"),
    modify: t("Modified", "Modifié"),
    reject: t("Rejected", "Rejeté"),
  };
  return hint(
    t("Suggested risk", "Risque suggéré") +
      " · " +
      esc(s.score || "—") +
      " · " +
      esc(decisions[s.inputs.decision]) +
      " · " +
      esc(s.inputs.reason),
  );
}
