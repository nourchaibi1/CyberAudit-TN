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
  return !!d.final && (d.status==="na" ? !!d.justification?.trim() : !!d.evidence?.length && d.evidence.every(k=>a.integrity[k]==="ok"));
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
      ${select("qQueue",t("Review queue","File de revue"),[["ready",t("Ready for review","Prêt à examiner")],["evidence",t("Needs additional evidence","Preuves complémentaires")],["manual",t("Requires manual assessment","Évaluation manuelle")],["conflict",t("Conflicting evidence","Preuves contradictoires")],["reviewed",t("Reviewed","Examiné")],["na",t("Not applicable — auditor confirmed","Sans objet — confirmé")]])}
      ${select("qGroup",t("Category","Catégorie"),[["",t("All categories","Toutes les catégories")],...groups])}
      ${select("qStatus",t("Status","État"),[["",t("All statuses","Tous les états")],...Object.entries(answerLabels())])}
      ${field("qSearch",t("Search controls","Chercher un contrôle"),'type="search"')}
      <label>${t("Import questionnaire","Importer un questionnaire")} <input name="qImport" type="file" accept=".csv,.json"></label>
      <label>${t("Add policy or procedure","Ajouter une politique ou proc\u00e9dure")} <input name="qDocument" type="file" accept=".pdf,.txt"></label>
      <button type="button" class="mini" data-do="question:template:csv">${t("CSV template","Mod\u00e8le CSV")}</button>
      <button type="button" class="mini" data-do="question:template:json">${t("JSON template","Mod\u00e8le JSON")}</button>
    </div><div id="answerProgress" role="status"></div>
    ${a.importIssues?.length?`<details><summary>${t("Import issues","Probl\u00e8mes d’import")}: ${a.importIssues.length}</summary><ul>${a.importIssues.map(x=>`<li>${esc(x.row)} · ${esc(x.issue)}</li>`).join("")}</ul></details>`:""}
    <small>${t("Only finalized decisions with intact evidence count toward completion. Technical results never set a decision.","Seules les décisions finalisées avec preuves intactes sont comptées. Les résultats techniques ne fixent aucune décision.")}</small>`)
    + '<div id="questions" class="stack"></div>';
}

let questionPage = 0;
function filterQuestions() {
  const data=state.catalog.assessment, framework=$("[name=qFramework]").value;
  const queue=$("[name=qQueue]").value;
  const group=$("[name=qGroup]").value, status=$("[name=qStatus]").value;
  const query=$("[name=qSearch]").value.trim().toLowerCase();
  const answer=c=>a.answers?.[framework+":"+c.ref] || {status:"unassessed"};
  const complete=c=>answerComplete(answer(c));
  const total=data.controls.filter(complete).length;
  const rows=data.controls.filter(c=>{
    const d=answer(c), refs=state.guided.links[framework+":"+c.ref]||[];
    const applicable=c.links.filter(l=>l.approvedReferences?.[framework]);
    const conditional=applicable.some(l=>l.condition);
    const imported=a.imports?.[framework+":"+c.ref];
    const verificationRequested=!!d.verification_requested;
    const sourceStatuses=new Set(a.rows.filter(r=>applicable.some(l=>l.source===r.control)).map(r=>r.status));
    const isConflict=!!imported?.conflict||(sourceStatuses.has("PASS")&&(sourceStatuses.has("FAIL")||sourceStatuses.has("PARTIAL")));
    const queueMatch=queue==="reviewed"?answerComplete(d)&&d.status!=="na":queue==="na"?answerComplete(d)&&d.status==="na":queue==="conflict"?isConflict:queue==="ready"?(refs.length>0||!!imported)&&!conditional&&!verificationRequested&&!answerComplete(d):queue==="manual"?applicable.length===0&&!imported&&!verificationRequested&&!answerComplete(d):(verificationRequested||applicable.length>0&&(!refs.length||conditional))&&!answerComplete(d);
    return queueMatch && (!group || group===c.ref[0]) && (!status || d.status===status)
    && [c.ref,...c.summary,...c.question,...c.expected,...c.links.map(l=>l.source)].join(" ").toLowerCase().includes(query);
  });
  const pageSize = 10;
  const pageCount = Math.max(1, Math.ceil(rows.length / pageSize));
  questionPage = Math.min(questionPage, pageCount - 1);
  const visible = rows.slice(questionPage * pageSize, (questionPage + 1) * pageSize);
  $("#answerProgress").innerHTML=`<div class="between"><b>${total} / 93 · ${t("Finalized","Finalisés")}</b>
    <small>${rows.length} ${rows.length===1?t("control shown","contrôle affiché"):t("controls shown","contrôles affichés")}</small></div>
    <progress aria-label="${t("Completion","Avancement")}" value="${total}" max="93"></progress>`;
  $("#questions").innerHTML=Object.entries(data.categories).map(([k,name])=>{
    const subset=visible.filter(c=>c.ref[0]===k);
    if(!subset.length) return "";
    return `<details class="questionCategory"><summary>${k} · ${esc(name[+fr])} · ${subset.length}</summary><div class="stack">${subset.map(c=>{
      const d=answer(c);
      const phase=answerPhase(d);
      return `<div class="questionRow"><label class="check"><input type="checkbox" name="groupRef" value="${esc(c.ref)}" aria-label="${esc(t("Select for grouped review","Sélectionner pour la revue groupée"))}"></label><div><b>${c.ref} · ${esc(c.summary[+fr])}</b>
        <p>${esc(c.question[+fr])}</p><small>${t("Expected evidence","Preuves attendues")} · ${esc(c.expected[+fr])}</small></div>
        <div>${badge(complete(c)?({partial:"PARTIAL",noncompliant:"FAIL",compliant:"PASS"}[d.status]||"manual"):d.updated?"draft":"manual",answerLabels()[d.status])}<small>${phase}</small></div>
        ${btn(t("Review","Examiner"),"question:"+c.ref,"mini",13)}</div>`;
    }).join("")}</div></details>`;
  }).join("") || hint(t("No matching controls","Aucun contrôle correspondant"));
  $("#questions").insertAdjacentHTML("afterbegin",`<div class="between"><small>${t("Grouped review requires matching questions, evidence review and explicit confirmation.","La revue groupée exige des questions identiques, la revue des preuves et une confirmation explicite.")}</small>${btn(t("Review selected group","Examiner le groupe sélectionné"),"question:group","mini")}</div><div class="pager between"><small>${rows.length ? questionPage * pageSize + 1 : 0}–${Math.min((questionPage + 1) * pageSize, rows.length)} / ${rows.length}</small><div class="row"><button type="button" class="mini" data-qpage="-1" ${questionPage ? "" : "disabled"}>${t("Previous", "Précédent")}</button><button type="button" class="mini" data-qpage="1" ${questionPage + 1 < pageCount ? "" : "disabled"}>${t("Next", "Suivant")}</button></div></div>`);
}

function observations(c,framework) {
  const items=c.links.map(link=>{
    const source=link.source;
    const labels={owner:t("Owner","Responsable"),criticality:t("Criticality","Criticité"),local:t("Local snapshot","Relevé local"),nmap:"Nmap XML"};
    const values=[];
    if(a.availableSources.includes(source)){
      for(const row of a.rows){
        if(row.control===source && ["PASS","FAIL","PARTIAL"].includes(row.status) &&
          row.links.some(l=>l.framework==="ANCS")) values.push(L(row.status)+" · "+safeFinding(row.observed));
      }
      for(const asset of Object.values(a.assets||{})){
        const annotation=["owner","criticality"].includes(source);
        const h=asset.history.findLast(h=>a.integrity[h.ref]==="ok" && (annotation || h.source===source));
        if(h && (!annotation || (asset[source] && asset[source]!=="unknown")))
          values.push(annotation?asset[source]:t("Verified asset observation","Observation d’actif vérifiée"));
      }
    }
    return `<p><b>${esc(link.approvedReferences[framework]||link.legacy)} · ${esc(labels[source]||source)}</b>
      ${link.condition ? "<br>"+esc(link.condition[+fr]) : ""}
      <small>${esc((framework==="iso" && link.isoReason || link.reason)[+fr])} · ${esc(link.limit[+fr])}</small>
      ${esc(values.join(" / ")||t("No observation","Aucune observation"))}</p>`;
  });
  return items.join("") || t("Manual review only","Revue manuelle uniquement");
}

function suggestionFor(c,framework) {
  const base=a.questionSuggestions?.[framework+":"+c.ref]||{evidence:[],findings:[],status:"unassessed",conditional:false};
  const imported=a.imports?.[framework+":"+c.ref];
  const documents=a.documentSuggestions?.[c.ref]||[];
  const other=framework==="ancs"?"iso":"ancs";
  const evidence=[...new Set([...(base.evidence||[]),...(a.questionSuggestions?.[other+":"+c.ref]?.evidence||[]),...(imported?.evidence||[]),...documents.map(x=>x.file)])].filter(k=>a.integrity[k]==="ok");
  const status=base.status!=="unassessed"?base.status:imported?.status||"unassessed";
  const label=base.conflict?t("Mapped sources report conflicting results; verify each source.","Les sources liées présentent des résultats contradictoires ; vérifier chaque source."):base.status==="noncompliant"?t("A mapped technical check reported a failure; verify the scope before deciding.","Un contrôle technique lié a signalé un échec ; vérifier le périmètre avant de décider."):base.status==="partial"?t("A mapped technical check reported a partial result; confirm remaining coverage.","Un contrôle technique lié a signalé un résultat partiel ; vérifier la couverture restante."):"";
  return {...base,evidence,status,notes:label,imported,documents};
}

function openQuestion(ref,framework=$("[name=qFramework]").value) {
  const c=state.catalog.assessment.controls.find(v=>v.ref===ref);
  const saved=a.answers?.[framework+":"+ref];
  const imported=a.imports?.[framework+":"+ref];
  const suggested=page===15&&!saved;
  const proposal=suggestionFor(c,framework);
  const d=saved || (suggested?{evidence:[...new Set(proposal.evidence)],notes:proposal.notes||"",status:proposal.status}:{});
  const evidence=a.files.filter(x=>["attachment","audit","csv","local","nmap"].includes(x.kind));
  const risks=a.risks.map(r=>[r.id,r.id+" · "+r.finding]);
  const text=(name,label)=>`<label>${label}<textarea name="${name}" maxlength="4000">${esc(d[name])}</textarea></label>`;
  modal(ref+" · "+esc(c.summary[+fr]),`
    <div class="subtle stack"><small>${framework==="iso"?"ISO/IEC 27002:2022":"ANCS v3.1"} · p. ${c[framework]}</small>
      <b>${esc(c.question[+fr])}</b>
      <p>${t("Expected evidence","Preuves attendues")} · ${esc(c.expected[+fr])}</p></div>
    ${suggested&&d.evidence.length?hint(t("Suggested from mapped evidence. This is not a compliance conclusion; verify scope and limits.","Suggestion issue des preuves liées. Ce n’est pas une conclusion de conformité ; vérifier le périmètre et les limites.")):""}
    ${imported?`<details><summary>${t("Imported questionnaire draft · revalidation required","Brouillon importé · revalidation requise")}</summary><p>${esc(imported.framework_version)} · ${esc(imported.audit_scope)} · ${esc(imported.assessment_date)}</p><p>${esc(imported.justification||"")}</p>${imported.conflict?hint(t("Conflicts with a saved answer. Review both records.","En conflit avec une réponse enregistrée. Examiner les deux dossiers."),true):""}</details>`:""}
    ${proposal.documents.length?`<details><summary>${t("Document excerpts for review","Extraits de document à examiner")} · ${proposal.documents.length}</summary>${proposal.documents.map(x=>`<p>${esc(x.excerpt)}<br><small>${esc(x.terms.join(", "))} · ${a.integrity[x.file]==="ok"?t("Verified","Vérifié"):t("Needs verification","À vérifier")}</small></p>`).join("")}<p>${t("A policy document does not prove that the control is implemented.","Un document de politique ne prouve pas la mise en œuvre du contrôle.")}</p></details>`:""}
    ${proposal.findings.length?`<details><summary>${t("Suggested answer and supporting evidence","Réponse suggérée et éléments associés")} · ${proposal.findings.length}</summary><p>${esc(proposal.notes||t("Technical results are supporting evidence only.","Les résultats techniques sont des éléments d’appui uniquement."))}</p><p>${t("Evidence sufficiency","Suffisance des preuves")} · ${proposal.conditional?t("Conditional; corroboration required","Conditionnelle ; corroboration requise"):t("Limited to observed devices and settings","Limitée aux appareils et paramètres observés")}</p><p>${t("Remaining limitation","Limite restante")} · ${t("One technical observation does not establish organization-wide practice.","Une observation technique ne démontre pas une pratique à l’échelle de l’organisation.")}</p></details>`:""}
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
    ${check("verification_requested",t("Request further verification","Demander une vérification complémentaire"),!!d.verification_requested)}
    ${check("final",t("Finalize with evidence and justification","Finaliser avec preuves et justification"),!!d.final)}
    `,"answer",t("Save assessment","Enregistrer l’évaluation"));
  $("#modal").dataset.ref=ref;
  $('form[data-action="answer"]').dataset.framework=framework;
  $("dialog").scrollTop=0;
}

function downloadQuestionnaireTemplate(extension) {
  const body=extension==="json"?JSON.stringify({framework_version:"ANCS v3.1",audit_scope:"Replace with exact audit scope",assessment_date:"YYYY-MM-DD",answers:[{framework:"ancs",ref:"5.1",status:"partial",justification:"",notes:"",recommendation:""}]},null,2):"framework,framework_version,audit_scope,assessment_date,ref,status,justification,notes,recommendation\r\nancs,ANCS v3.1,Replace with exact audit scope,YYYY-MM-DD,5.1,partial,,,,\r\n";
  const blob=new Blob([body],{type:extension==="json"?"application/json":"text/csv;charset=utf-8"});
  const link=document.createElement("a");link.href=URL.createObjectURL(blob);link.download=`cyberaudit-questionnaire-template.${extension}`;link.click();URL.revokeObjectURL(link.href);
}

async function importQuestionnaire(file) {
  const upload=await filePayload("attachment",file);
  await api("questionnaire_import",{upload});
  draw();
  notify(t("Imported as unreviewed drafts. Check the issue list.","Importé comme brouillons non validés. Vérifiez les problèmes détectés."));
}

async function importPolicyDocument(file) {
  const upload=await filePayload("attachment",file);
  await api("document_import",{upload});
  draw();
  notify(t("Document saved. Suggested controls need human review.","Document enregistré. Les contrôles suggérés doivent être examinés."));
}

function openGroupReview() {
  const refs = [...document.querySelectorAll('input[name="groupRef"]:checked')].map(x => x.value);
  if (refs.length < 2) throw Error(t("Select at least two controls.", "S\u00e9lectionnez au moins deux contr\u00f4les."));
  const framework = $("[name=qFramework]").value;
  const controls = refs.map(ref => state.catalog.assessment.controls.find(c => c.ref === ref));
  if (controls.some(c => !c)) throw Error(t("Unknown control in grouped review.", "Contr\u00f4le inconnu dans la revue group\u00e9e."));
  const body = controls.map(c => {
    const proposal = suggestionFor(c, framework);
    const related = c.links.filter(l => l.approvedReferences?.[framework]);
    const evidence = proposal.evidence.map(key => {
      const file = a.files.find(x => x.key === key);
      return `<label class="check"><input type="checkbox" name="groupEvidence_${c.ref}" value="${esc(key)}" checked>${esc(file?.original_name || file?.name || t("Evidence file", "Fichier de preuve"))} \u00b7 ${esc(L(a.integrity[key]))}</label>`;
    }).join("") || hint(t("No supporting evidence", "Aucun justificatif"));
    const limits = related.map(l => l.limit[+fr]).filter(Boolean);
    return `<details open><summary>${esc(c.ref)} \u00b7 ${esc(c.summary[+fr])} \u00b7 ${esc(proposal.status)}</summary><p>${esc(c.question[+fr])}</p><p>${t("Expected evidence", "Preuves attendues")} \u00b7 ${esc(c.expected[+fr])}</p><p>${t("Remaining limitations", "Limites restantes")} \u00b7 ${esc(limits.join("; ") || t("Manual assessment required", "\u00c9valuation manuelle requise"))}</p><label>${t("Suggested answer", "R\u00e9ponse sugg\u00e9r\u00e9e")} ${select("groupStatus_" + c.ref, t("Answer", "R\u00e9ponse"), Object.entries(answerLabels()), proposal.status)}</label><label class="check"><input type="checkbox" name="groupFinalize_${c.ref}">${t("Finalize this control", "Finaliser ce contr\u00f4le")}</label><label class="check"><input type="checkbox" name="groupVerification_${c.ref}">${t("Request further verification", "Demander une v\u00e9rification compl\u00e9mentaire")}</label><label>${t("Auditor note", "Note de l'auditeur")}<textarea name="groupNotes_${c.ref}" maxlength="4000"></textarea></label><label>${t("Justification", "Justification")}<textarea name="groupJustification_${c.ref}" maxlength="4000"></textarea></label><fieldset><legend>${t("Supporting evidence", "\u00c9l\u00e9ments justificatifs")}</legend>${evidence}</fieldset></details>`;
  }).join("");
  modal(t("Review grouped controls", "Examiner un groupe de contr\u00f4les"), `<p>${t("Each control keeps its own proposed answer and framework decision.", "Chaque contr\u00f4le conserve sa r\u00e9ponse propos\u00e9e et sa d\u00e9cision propres au r\u00e9f\u00e9rentiel.")}</p>${body}<label class="check"><input type="checkbox" name="groupConfirm">${t("I reviewed every listed control, proposal and limitation and confirm this grouped action.", "J'ai examin\u00e9 chaque contr\u00f4le, r\u00e9ponse propos\u00e9e et limite, et confirme cette action group\u00e9e.")}</label><input type="hidden" name="groupRefs" value="${esc(refs.join(","))}">`, "answerGroup", t("Save group", "Enregistrer le groupe"));
  $('form[data-action="answerGroup"]').dataset.framework = framework;
}

async function saveAnswerGroup(form) {
  const fields=new FormData(form);
  if(!fields.has("groupConfirm")) throw Error(t("Explicitly confirm the grouped action.","Confirmez explicitement l’action groupée."));
  const refs=String(fields.get("groupRefs")).split(",");
  const answers=refs.map(ref=>({
    ref,status:fields.get("groupStatus_"+ref),final:fields.has("groupFinalize_"+ref),
    justification:String(fields.get("groupJustification_"+ref)||"").trim(),
    notes:String(fields.get("groupNotes_"+ref)||"").trim(),recommendation:"",
    verification_requested:fields.has("groupVerification_"+ref),
    evidence:fields.getAll("groupEvidence_"+ref),risk:"",
  }));
  for(const item of answers) if(item.final&&(item.status==="unassessed"||(item.status==="na"&&!item.justification)||(item.status!=="na"&&!item.evidence.length))) throw Error(t("Final decisions need supporting evidence and justification.","Les d\u00e9cisions finales exigent des preuves et une justification."));
  await api("answer_group",{framework:form.dataset.framework,answers,confirmed:true});
  $("dialog").close();draw();notify(t("Grouped drafts saved. Each control remains separately recorded.","Brouillons group\u00e9s enregistr\u00e9s. Chaque contr\u00f4le reste enregistr\u00e9 s\u00e9par\u00e9ment."));
}

async function saveAnswer(form){
  const fields=new FormData(form);
  const {framework,ref}=form.dataset;
  const data={framework,ref,final:fields.has("final"),evidence:fields.getAll("evidence"),verification_requested:fields.has("verification_requested")};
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
