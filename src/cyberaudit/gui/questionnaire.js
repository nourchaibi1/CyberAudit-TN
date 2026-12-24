"use strict";

function answerLabels() {
  return {
    unassessed: t("Not assessed","Non évalué"),
    compliant: t("Compliant","Conforme"),
    partial: t("Partially compliant","Partiellement conforme"),
    noncompliant: t("Noncompliant","Non conforme"),
    na: t("Not applicable","Non applicable"),
  };
}

function answerComplete(d) {
  return d.final && d.evidence.length > 0 && d.evidence.every(k=>a.integrity[k]==="ok");
}

function answerPhase(d) {
  if (!d.final) return d.updated ? L("draft") : "";
  return answerComplete(d) ? t("Final","Finalisé") : t("Check evidence","Vérifier les preuves");
}

function riskAnswers(id) {
  return Object.values(a.answers || {}).filter(d => d.risk === id)
    .map(d => `<small>${d.framework === "iso" ? "ISO 27002" : "ANCS"} · ${esc(d.ref)} · ${esc(answerLabels()[d.status])} · ${answerPhase(d)}</small>`).join("");
}

function questionnaireView() {
  const data = state.catalog.assessment;
  const groups = Object.entries(data.categories).map(([k,name]) =>
    [k, name[+fr]+" · "+data.controls.filter(c=>c.ref.startsWith(k+".")).length]);
  return box(t("Control review","Revue des contrôles"),
    `<div id="questionFilters" class="row">
      ${select("qFramework",t("Framework","Référentiel"),[["ancs","ANCS v3.1"],["iso","ISO/IEC 27002:2022"]])}
      ${select("qGroup",t("Category","Catégorie"),[["",t("All categories","Toutes les catégories")],...groups])}
      ${select("qStatus",t("Status","État"),[["",t("All statuses","Tous les états")],...Object.entries(answerLabels())])}
      ${field("qSearch",t("Search controls","Chercher un contrôle"),'type="search"')}
    </div><div id="answerProgress" role="status"></div>
    <small>${t("Only finalized decisions with intact evidence count toward completion. Technical results never set a decision.","Seules les décisions finalisées avec preuves intactes sont comptées. Les résultats techniques ne fixent aucune décision.")}</small>`)
    + '<div id="questions" class="stack"></div>';
}

function filterQuestions() {
  const data=state.catalog.assessment, framework=$("[name=qFramework]").value;
  const group=$("[name=qGroup]").value, status=$("[name=qStatus]").value;
  const query=$("[name=qSearch]").value.trim().toLowerCase();
  const answer=c=>a.answers?.[framework+":"+c.ref] || {status:"unassessed"};
  const complete=c=>answerComplete(answer(c));
  const total=data.controls.filter(complete).length;
  const rows=data.controls.filter(c=>(!group || group===c.ref[0]) && (!status || answer(c).status===status)
    && [c.ref,...c.summary,...c.question,...c.expected,...c.links.map(l=>l.source)].join(" ").toLowerCase().includes(query));
  $("#answerProgress").innerHTML=`<div class="between"><b>${total} / 93 · ${t("Finalized","Finalisés")}</b>
    <small>${rows.length} ${rows.length===1?t("control shown","contrôle affiché"):t("controls shown","contrôles affichés")}</small></div>
    <progress aria-label="${t("Completion","Avancement")}" value="${total}" max="93"></progress>`;
  $("#questions").innerHTML=Object.entries(data.categories).map(([k,name])=>{
    const subset=rows.filter(c=>c.ref[0]===k);
    if(!subset.length) return "";
    return box(k+" · "+esc(name[+fr]),subset.map(c=>{
      const d=answer(c);
      const phase=answerPhase(d);
      return `<div class="questionRow"><div><b>${c.ref} · ${esc(c.summary[+fr])}</b>
        <p>${esc(c.question[+fr])}</p><small>${t("Expected evidence","Preuves attendues")} · ${esc(c.expected[+fr])}</small></div>
        <div>${badge(complete(c)?({partial:"PARTIAL",noncompliant:"FAIL",compliant:"PASS"}[d.status]||"manual"):d.updated?"draft":"manual",answerLabels()[d.status])}<small>${phase}</small></div>
        ${btn(t("Review","Examiner"),"question:"+c.ref,"mini",13)}</div>`;
    }).join(""));
  }).join("") || hint(t("No matching controls","Aucun contrôle correspondant"));
}

function observations(c,framework) {
  const items=c.links.map(link=>{
    const source=link.source;
    const labels={owner:t("Owner","Responsable"),criticality:t("Criticality","Criticité"),local:t("Local snapshot","Relevé local"),nmap:"Nmap XML"};
    const values=[];
    if(a.availableSources.includes(source)){
      for(const row of a.rows){
        if(row.control===source && ["PASS","FAIL","PARTIAL"].includes(row.status) &&
          row.links.some(l=>l.framework==="ANCS")) values.push(L(row.status)+" · "+row.observed);
      }
      for(const asset of Object.values(a.assets||{})){
        const annotation=["owner","criticality"].includes(source);
        const h=asset.history.findLast(h=>a.integrity[h.ref]==="ok" && (annotation || h.source===source));
        if(h && (!annotation || (asset[source] && asset[source]!=="unknown")))
          values.push([h.hostname,...h.ips,annotation?asset[source]:""].filter(Boolean).join(" · "));
      }
    }
    return `<p><b>${esc(link.approvedReferences[framework]||link.legacy)} · ${esc(labels[source]||source)}</b>
      ${link.condition ? "<br>"+esc(link.condition[+fr]) : ""}
      <small>${esc((framework==="iso" && link.isoReason || link.reason)[+fr])} · ${esc(link.limit[+fr])}</small>
      ${esc(values.join(" / ")||t("No observation","Aucune observation"))}</p>`;
  });
  return items.join("") || t("Manual review only","Revue manuelle uniquement");
}

function openQuestion(ref,framework=$("[name=qFramework]").value) {
  const c=state.catalog.assessment.controls.find(v=>v.ref===ref);
  const saved=a.answers?.[framework+":"+ref];
  const other=a.answers?.[(framework==="ancs"?"iso":"ancs")+":"+ref];
  const suggested=page===15&&!saved;
  const d=saved || (suggested?{evidence:[...new Set([...(state.guided.links[framework+":"+ref]||[]),...(other?.evidence||[]).filter(k=>a.integrity[k]==="ok")])],notes:other?.notes||"",status:other&&answerComplete(other)?other.status:"unassessed"}:{});
  const evidence=a.files.filter(x=>["attachment","audit","csv","local","nmap"].includes(x.kind));
  const risks=a.risks.map(r=>[r.id,r.id+" · "+r.finding]);
  const text=(name,label)=>`<label>${label}<textarea name="${name}" maxlength="4000">${esc(d[name])}</textarea></label>`;
  modal(ref+" · "+esc(c.summary[+fr]),`
    <div class="subtle stack"><small>${framework==="iso"?"ISO/IEC 27002:2022":"ANCS v3.1"} · p. ${c[framework]}</small>
      <b>${esc(c.question[+fr])}</b>
      <p>${t("Expected evidence","Preuves attendues")} · ${esc(c.expected[+fr])}</p></div>
    ${suggested&&(d.evidence.length||other)?hint(t("Suggested from related records. Verify before finalizing.","Suggestion issue du dossier. Vérifiez avant de finaliser.")):""}
    <details open class="qObservations"><summary>${t("Technical observations","Observations techniques")}</summary>
      ${observations(c,framework)}</details>
    <div class="split">
      ${select("status",t("Decision","Décision"),Object.entries(answerLabels()),d.status)}
      ${select("risk",t("Link existing risk","Lier un risque existant"),[["",t("No link","Aucun lien")],...risks],d.risk)}
    </div>
    ${d.risk && !risks.some(([k])=>k===d.risk)?hint(t("Previous risk unavailable. Saving replaces its link.","Risque précédent indisponible. Enregistrer remplacera son lien.")):""}
    <div class="split">${text("notes",t("Auditor notes","Notes d’audit"))}
      ${text("recommendation",t("Corrective recommendations","Recommandations correctives"))}</div>
    ${text("justification",t("Justification · explain any exclusion","Justification · expliquer toute exclusion"))}
    <fieldset><legend>${t("Supporting documents","Justificatifs")}</legend>
    ${evidence.map(x=>`<label class="check"><input type="checkbox" name="evidence" value="${esc(x.key)}"
      ${a.integrity[x.key]!=="ok"?"disabled":d.evidence?.includes(x.key)?"checked":""}>
      ${esc(x.original_name||x.name)} · ${esc(x.sha256.slice(0,10))} ${a.integrity[x.key]!=="ok"?esc(L(a.integrity[x.key])):""}</label>`).join("")}
    <label>${t("Attach on save","Joindre à l’enregistrement")} · PDF ≤ 12 MB · TXT, CSV, JSON ≤ 2 MB
    <input type="file" name="document" accept=".pdf,.txt,.csv,.json"></label></fieldset>
    ${check("final",t("Finalize with evidence and justification","Finaliser avec preuves et justification"),!!d.final)}
    `,"answer",t("Save assessment","Enregistrer l’évaluation"));
  $("#modal").dataset.ref=ref;
  $("#modal").dataset.framework=framework;
  $("dialog").scrollTop=0;
}

async function saveAnswer(form){
  const fields=new FormData(form);
  const {framework,ref}=form.dataset;
  const data={framework,ref,final:fields.has("final"),evidence:fields.getAll("evidence")};
  for(const k of ["status","notes","recommendation","justification","risk"]) data[k]=fields.get(k).trim();
  const file=form.elements.document.files[0];
  if((data.final||data.status==="na")&&!data.justification)
    throw Error(t("Explain the decision or exclusion.","Justifiez la décision ou l’exclusion."));
  if(data.final && (data.status==="unassessed"||(!file && !data.evidence.length)))
    throw Error(t("Choose a decision and attach or select evidence.","Choisissez une décision et ajoutez une preuve."));
  if(file) data.upload=await filePayload("attachment",file);
  await api("answer",data);
  $("dialog").close();
  if(page===15)draw();else filterQuestions();
  notify(t("Assessment saved","Évaluation enregistrée"));
}
