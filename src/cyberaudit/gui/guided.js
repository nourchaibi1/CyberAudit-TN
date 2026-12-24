"use strict";
const guideNames = () =>
  t(
    [
      "Audit scope",
      "Collect evidence",
      "Review controls",
      "Map findings",
      "Assess risks",
      "Plan actions",
      "Generate report",
    ],
    [
      "Périmètre",
      "Collecter les preuves",
      "Revoir les contrôles",
      "Mapper les constats",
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
  const rows = new Map();
  for (const [key, done] of Object.entries(state.guided.decisions)) {
    const [fw, ref] = key.split(":");
    if (!rows.has(ref)) rows.set(ref, []);
    rows
      .get(ref)
      .push(
        btn(
          frameworkNames[fw] + " · " + guideStatus(done ? "done" : "pending"),
          "guide:review:" + key,
          "mini",
        ),
      );
  }
  return (
    guideModules([13, 14, 8]) +
    '<div class="guideList">' +
    [...rows]
      .map(([ref, buttons]) => {
        const c = state.catalog.assessment.controls.find((x) => x.ref === ref);
        const prompt = c ? c.question : state.csf.core[ref].explanation;
        return (
          '<div class="guideItem"><b>' +
          esc(ref) +
          " · " +
          esc(prompt[+fr]) +
          '</b><div class="row">' +
          buttons.join("") +
          "</div></div>"
        );
      })
      .join("") +
    "</div>"
  );
}
function guideMappings() {
  const items = Object.entries(state.guided.links).map(([key, refs]) => {
    const [fw, ref] = key.split(":");
    const c = state.catalog.assessment.controls.find((x) => x.ref === ref);
    const content = c
      ? observations(c, fw)
      : refs
          .map((k) => {
            const [src, id] = k.split("/"),
              r = state.csf.routes[src];
            return (
              "<p>" +
              esc([src, id, r[fr ? 4 : 2], r[fr ? 5 : 3]].join(" · ")) +
              "</p>"
            );
          })
          .join("");
    return (
      "<details><summary>" +
      esc(frameworkNames[fw] + " · " + ref) +
      "</summary>" +
      content +
      "</details>"
    );
  });
  return (
    guideModules([4, 8]) +
    hint(
      t(
        "Links suggest evidence. Review limits before use.",
        "Les liens indiquent des preuves possibles. Vérifiez leurs limites.",
      ),
    ) +
    (items.length
      ? items.join("") +
        btn(
          t("Confirm review", "Confirmer la revue"),
          "guide:reviewed",
          "primary",
        )
      : hint(t("No matching evidence", "Aucune preuve correspondante")))
  );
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
      return guideControls();
    case 4:
      return guideMappings();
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
    notes[n - 1] +
    "</p></details>"
  );
}
function guidePage() {
  if (!a) return guidePicker();
  const g = a.guide || { step: 1 },
    n = g.step,
    s = state.guided,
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
        guideStatus(s.states[i]) +
        "</small></button>",
    )
    .join("");
  const skip = s.states[n - 1] === "skipped" ? g.skipped?.[n] : null;
  const canSkip =
    s.states[n - 1] !== "done" &&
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
  if (cmd === "step") await api("guide", { step: +value });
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
