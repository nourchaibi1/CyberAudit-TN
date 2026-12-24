"use strict";

function riskTools() {
  return '<div class="between">' +
    btn(t("New scenario","Nouveau scénario"),"scenario","primary") +
    btn(t("Matrix thresholds","Seuils de la matrice"),"matrix","mini") +
    '</div><small>' + t(
      "ISO/IEC 27005:2018 §§7–12, superseded by 2022. The 5×5 matrix and thresholds are project choices.",
      "ISO/IEC 27005:2018 §§7–12, remplacée en 2022. La matrice 5×5 et les seuils sont propres au projet."
    ) + '</small>';
}

function matrixEditor() {
  modal(t("Current score thresholds","Seuils du score actuel"),
    hint(t("Enter three increasing minimum scores from 2 to 25. Review earlier decisions after changing thresholds.",
           "Saisissez trois seuils croissants de 2 à 25. Réexaminez les décisions après modification.")) +
    ["medium","high","critical"].map((k,i)=>field(k,L(k),'type="number" min="2" max="25" required',thresholds()[i])).join(""),
    "matrix",t("Apply","Appliquer"));
}

function phases() {
  return {
    initial:t("Initial","Initial"),
    forecast:t("Estimated residual","Résiduel estimé"),
    reassessed:t("Reassessed after verification","Réévalué après vérification")
  };
}

function approvals() {
  return {
    pending:t("Decision pending","Décision en attente"),
    approved:t("Plan approved","Plan approuvé"),
    rejected:t("Rejected","Refusé"),
    accepted:t("Risk accepted","Risque accepté")
  };
}

function lifeHistory(d) {
  const values = [d.information, d.evaluation, d.plan, approvals()[d.approval],
    d.approver, d.decided_on, d.reason, d.verifier, d.verified_on, d.next_review];
  for (const [key,label] of Object.entries(phases())) {
    const pair = d[key];
    if (pair) values.push(label+" "+pair.likelihood+" × "+pair.impact+" · "+pair.basis);
  }
  return values.filter(Boolean).join(" · ");
}

function lifeSummary(id) {
  const d = a.drafts[id]?.lifecycle;
  if (!d) return "";
  const broken = [...d.evidence,d.observation].some(k=>k && a.integrity[k]!=="ok");
  const lines = [];
  if (d.information) lines.push(d.information);
  for (const [key,label] of Object.entries(phases())) {
    const pair = d[key];
    if (pair && !(broken && key==="reassessed"))
      lines.push(label+" · "+pair.likelihood*pair.impact);
  }
  if (broken) lines.push(t("Check evidence before relying on this decision","Vérifier les preuves avant toute décision"));
  else if (d.approval!=="pending" || d.plan) lines.push(approvals()[d.approval]);
  if (d.next_review) {
    const due = new Date(d.next_review+"T00:00:00") <= new Date();
    lines.push((due?t("Review due","Revue à effectuer"):t("Review","Revue"))+" · "+d.next_review);
  }
  return lines.map(s=>"<small>"+esc(s)+"</small>").join("");
}

function lifeEditor(d,chance,harm) {
  const input = (k,label,type="text")=>field("life_"+k,label,'maxlength="400" type="'+type+'"',d[k]||"");
  const dateField = (k,label)=>input(k,label,"date");
  const group = (id,title,body)=>'<details class="subtle" id="'+id+'"><summary><b>'+title+'</b></summary><div class="form">'+body+'</div></details>';
  const sources = [["",t("No inventory link","Sans lien d’inventaire")]];
  for (const asset of assetList()) {
    const h = asset.history.at(-1);
    const name = [asset.device,h.hostname,...h.ips,L(asset.criticality)].filter(Boolean).join(" · ");
    sources.push([asset.id,name]);
    for (const row of asset.history) {
      sources.push([asset.id+"/"+row.ref, [row.source,...row.ips,row.hostname,a.files.find(f=>f.key===row.ref)?.name,row.ref.slice(0,8)].filter(Boolean).join(" · ")]);
    }
  }
  const link = [d.asset,d.observation].filter(Boolean).join("/");
  const files = a.files.filter(x=>["attachment","audit","csv","local","nmap"].includes(x.kind));
  const scores = Object.entries(phases()).map(([key,label])=>{
    const pair = d[key]||{};
    return '<b class="wide">'+label+'</b>'+
      select("life_"+key+"_l",L("likelihood"),chance,String(pair.likelihood||""))+
      select("life_"+key+"_i",L("impact"),harm,String(pair.impact||""))+
      area("life_"+key+"_basis",L("rationale"),pair.basis||"");
  }).join("");
  return group("scenario",t("Context, assets and evaluation","Contexte, actifs et évaluation")+" · §§7–8",
    input("context",t("Context and scope","Contexte et périmètre"))+
    input("criteria",t("Evaluation and acceptance criteria","Critères d’évaluation et d’acceptation"))+
    input("information",t("Information asset","Actif informationnel"))+
    select("life_criticality",t("Asset importance","Importance de l’actif"),["unknown",...levels].map(k=>[k,L(k)]),d.criticality)+
    select("life_source",t("Inventory asset or observation","Actif ou observation"),sources,link)+
    input("threat",t("Threat","Menace"))+
    input("weakness",t("Vulnerability","Vulnérabilité"))+
    input("controls",t("Existing safeguards","Mesures existantes"))+
    input("consequences",t("Potential business consequences","Conséquences métier possibles"))+
    input("evaluation",t("Evaluation against criteria","Évaluation selon les critères"))) +
  group("estimates",t("Initial and residual risk","Risque initial et résiduel")+" · §§8–9",scores+
    input("verifier",t("Treatment verified by","Traitement vérifié par"))+
    dateField("verified_on",t("Verification date","Date de vérification"))+
    '<small class="wide">'+t("Reassessment requires a verified treatment and supporting evidence below.","La réévaluation exige un traitement vérifié et une preuve ci-dessous.")+'</small>')+
  group("treatment",t("Plan, evidence and acceptance","Plan, preuves et acceptation")+" · §§9–10",
    area("life_plan",t("Treatment plan","Plan de traitement"),d.plan||"")+
    '<b class="wide">'+t("Supporting evidence","Preuves associées")+'</b>'+
    files.map(x=>'<label class="check"><input type="checkbox" name="life_files" value="'+esc(x.key)+'" '+
      (d.evidence?.includes(x.key)?"checked ":"")+'>'+esc(x.name)+" · "+esc(L(a.integrity[x.key]))+'</label>').join("")+
    select("life_approval",t("Explicit decision","Décision explicite"),Object.entries(approvals()),d.approval)+
    input("approver",t("Decision maker","Décideur"))+
    dateField("decided_on",t("Decision date","Date de décision"))+
    input("reason",t("Decision rationale","Motif de la décision")))+
  group("monitoring",t("Monitoring and review","Suivi et réexamen")+" · §§11–12",
    area("life_monitoring",t("Indicators, review interval and contacts","Indicateurs, fréquence et contacts"),d.monitoring||"")+
    dateField("reviewed",t("Last review","Dernière revue"))+
    dateField("next_review",t("Next review","Prochaine revue")))+
  '<h3>'+t("Current risk and treatment","Risque actuel et traitement")+'</h3>';
}

function readLifecycle(obj,form) {
  const life = {};
  for (const key of Object.keys(obj)) {
    if (!key.startsWith("life_")) continue;
    life[key.slice(5)] = obj[key].trim() || null;
    delete obj[key];
  }
  [life.asset, life.observation] = (life.source || "").split("/");
  life.asset ||= null;
  delete life.source;
  life.evidence = new FormData(form).getAll("life_files");
  delete life.files;
  if (life.evidence.some(k=>a.integrity[k]!=="ok") || (life.observation && a.integrity[life.observation]!=="ok"))
    throw Error(t("Replace damaged evidence or observations.","Remplacez les preuves ou observations altérées."));
  for (const [key,label] of Object.entries(phases())) {
    const likelihood = Number(life[key+"_l"]), impact = Number(life[key+"_i"]), basis = life[key+"_basis"];
    for (const suffix of ["_l","_i","_basis"]) delete life[key+suffix];
    if (likelihood || impact || basis) {
      if (!(likelihood && impact && basis)) throw Error(label+" · "+t("Enter both ratings and a rationale.","Saisissez les deux notes et une justification."));
      life[key] = {likelihood,impact,basis};
    }
  }
  if ((life.reassessed || life.verifier || life.verified_on) &&
      !(life.reassessed && life.verifier && life.verified_on && life.evidence.length && life.plan && obj.treatment!=="pending_review"))
    throw Error(t("Record the treatment, plan, reassessment, verifier, date and evidence together.",
                  "Indiquez le traitement, le plan, la réévaluation, le vérificateur, la date et la preuve."));
  if (life.approval!=="pending" && !(life.approver && life.reason && life.decided_on))
    throw Error(t("Supply a decision maker, date and rationale.","Indiquez le décideur, la date et le motif."));
  if (["approved","accepted"].includes(life.approval) && !(life.criteria && life.evaluation && life.plan && life.next_review && obj.owner && obj.likelihood && obj.impact && obj.rationale && obj.treatment!=="pending_review"))
    throw Error(t("Complete the criteria, evaluation, current score, owner, treatment, plan and next review.",
                  "Complétez les critères, l’évaluation, le score actuel, le responsable, le traitement, le plan et la prochaine revue."));
  if (life.approval==="accepted" && obj.treatment!=="accept" && !life.reassessed)
    throw Error(t("Reassess after verification before accepting residual risk.","Réévaluez après vérification avant d’accepter le risque résiduel."));
  return life;
}
