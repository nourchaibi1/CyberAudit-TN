"use strict";

const assetList = () => Object.values(a.assets || {});
const known = (value) => esc(value || L("unknown"));
const observedAt = (row) => (row.observed ? date(row.observed) : L("unknown"));
const assetSource = (k) =>
  k === "local" ? t("Local PC", "Poste local") : "Nmap XML";
const business = (k) =>
  ({
    critical: t("Critical", "Critique"),
    high: t("High", "Élevée"),
    medium: t("Medium", "Moyenne"),
    low: t("Low", "Faible"),
    unknown: L("unknown"),
  })[k];
const businessOptions = () =>
  ["unknown", "low", "medium", "high", "critical"].map((k) => [k, business(k)]);
const networkFiles = () =>
  a.files.filter((f) => ["nmap", "local"].includes(f.kind));
const invalidNetwork = () =>
  networkFiles().some((f) => a.integrity[f.key] !== "ok");
const integrityAlert = () =>
  invalidNetwork()
    ? hint(
        t(
          "Evidence missing or changed. Treat saved observations as unverified. Restore originals before export.",
          "Preuves absentes ou modifiées. Les observations enregistrées sont à vérifier. Restaurez les originaux avant export.",
        ),
        true,
      )
    : "";

function interfaceState(n) {
  if (n.connected === undefined) return "";
  return n.connected
    ? badge("ok", t("Connected", "Connectée"))
    : badge("absent", t("Disconnected", "Déconnectée"));
}

function reviewLocal(preview) {
  const active = preview.interfaces.filter((n) => n.connected && n.ips.length);
  const summary = active
    .map(
      (n) =>
        `<div class="subtle stack"><div class="between"><b>${known(n.name)}</b>${interfaceState(n)}</div>
    <p>${t("Subnet", "Sous-réseau")} · ${known(n.subnets.join(", "))}</p>
    <small>IP · ${known(n.ips.join(", "))}</small>
    <small>${t("Default gateway", "Passerelle par défaut")} · ${known(n.gateway.join(", "))}</small></div>`,
    )
    .join("");
  if (!active.length) {
    notify(
      t(
        "No connected interface with an IP address. Nothing saved.",
        "Aucune interface connectée avec une adresse IP. Aucun enregistrement.",
      ),
      "warning",
    );
    return;
  }
  modal(
    t("Review this PC", "Vérifier ce poste"),
    `<b>${known(preview.hostname)}</b>` +
      summary +
      hint(
        t(
          "Only this PC will be recorded. The snapshot includes all local interfaces, MAC addresses and DNS settings. No subnet will be scanned.",
          "Seul ce poste sera inventorié. Le relevé inclut toutes les interfaces locales, les adresses MAC et les paramètres DNS. Aucun sous-réseau ne sera analysé.",
        ),
      ) +
      check(
        "authorized",
        t(
          "I confirm this PC is in the authorized scope.",
          "Je confirme que ce poste fait partie du périmètre autorisé.",
        ),
      ),
    "local_snapshot",
    t("Save to inventory", "Enregistrer dans l’inventaire"),
  );
  $("#modal").dataset.key = preview.preview;
  $("#modal [name=authorized]").required = true;
}

function networkView() {
  const files = networkFiles().reverse();
  const interfaces = a.interfaces || [];
  const current = files.find((f) => f.key === a.local_ref);
  const dep = state.nmap;
  const connect = (type) =>
    ({
      Wireless80211: "Wi-Fi",
      Tunnel: t("Tunnel", "Tunnel"),
      Ethernet: "Ethernet",
    })[type] || (/^\d+$/.test(type) ? L("unknown") : type);
  const scopeLabel = (k) =>
    k === "single"
      ? t("Single device", "Un appareil")
      : k === "local"
        ? assetSource("local")
        : t("Network inventory", "Inventaire réseau");
  return (
    integrityAlert() +
    `<section class="hero between"><div><span class="eyebrow">${t("Evidence sources", "Sources de preuves")}</span><h2>${dep.available ? "Nmap " + esc(dep.version) : t("Nmap not detected", "Nmap non détecté")}</h2><p>${t("Optional dependency. XML imports work offline. No active discovery runs here.", "Dépendance facultative. Import XML hors ligne. Aucune découverte active.")}</p></div>${btn(titles()[12] + " · " + assetList().length, "page:12", "", 21)}</section>` +
    box(
      t("Local interfaces", "Interfaces locales"),
      `<div class="between"><p class="muted">${current ? date(current.date) + " · " + badge(a.integrity[current.key]) : t("No local configuration saved.", "Aucune configuration locale enregistrée.")}</p>${btn(a.info.simulated ? t("Load simulated settings", "Charger la simulation") : t("Read local settings", "Lire la configuration locale"), "snapshot", "primary", 2)}</div>` +
        (interfaces.length
          ? table(
              [
                t("Interface", "Interface"),
                t("IP address", "Adresse IP"),
                t("Subnet", "Sous-réseau"),
                t("Default gateway", "Passerelle par défaut"),
                "DNS",
              ],
              interfaces.map((n) => [
                `<b>${known(n.name)}</b> ${interfaceState(n)}<small>${known(connect(n.connection))} · ${known(n.mac)}</small>`,
                known(n.ips.map((ip) => ip.split("/")[0]).join(", ")),
                known(n.subnets.join(", ")),
                known(n.gateway.join(", ")),
                known(n.dns.join(", ")),
              ]),
            )
          : hint(
              a.info.simulated
                ? t(
                    "Simulation uses fictional interfaces only.",
                    "La simulation utilise uniquement des interfaces fictives.",
                  )
                : t(
                    "Read this computer’s saved network configuration without contacting other devices.",
                    "Consultez la configuration de ce poste sans contacter d’autres appareils.",
                  ),
            )),
    ) +
    box(
      t("Import an authorized report", "Importer un rapport autorisé"),
      `<div class="split"><div class="stack">${select(
        "xmlScope",
        t("Report scope", "Périmètre du rapport"),
        [
          ["inventory", scopeLabel("inventory")],
          ["single", scopeLabel("single")],
        ],
      )}
 <p>${t("Use an existing Nmap XML report from the approved scope. Only host identity, state and observation time enter the inventory.", "Utilisez un rapport XML Nmap du périmètre approuvé. Seuls l’identité, l’état et la date d’observation des hôtes alimentent l’inventaire.")}</p>
 <label class="check"><input id="permitXML" type="checkbox">${t("I’m authorized to import every device in this file.", "Je suis autorisé à importer tous les appareils de ce fichier.")}</label></div>
 ${upload("nmap", t("Import Nmap XML", "Importer le XML Nmap"), ".xml")}</div>`,
    ) +
    box(
      t("Assessment history", "Historique des évaluations"),
      files.length
        ? table(
            [
              t("Recorded", "Enregistrement"),
              t("Evidence", "Preuve"),
              t("Scope", "Périmètre"),
              t("Observations", "Observations"),
              t("Integrity", "Intégrité"),
              t("Original", "Original"),
            ],
            files.map((f) => [
              date(f.date),
              known(f.original_name || assetSource(f.kind)),
              scopeLabel(f.scope),
              f.count,
              badge(a.integrity[f.key]),
              a.integrity[f.key] === "ok"
                ? btn(
                    t("Download", "Télécharger"),
                    "download:" + f.key,
                    "mini",
                    16,
                  )
                : "—",
            ]),
          )
        : hint(
            t(
              "Saved snapshots and imports will appear here.",
              "Les configurations et les imports apparaîtront ici.",
            ),
          ),
    )
  );
}

function inventoryView() {
  const assets = assetList();
  if (!assets.length)
    return box(
      t("No assets recorded", "Aucun actif enregistré"),
      hint(
        t(
          "Start with a local snapshot or an authorized XML report.",
          "Commencez par la configuration locale ou un rapport XML autorisé.",
        ),
      ) + btn(titles()[11], "page:11", "primary", 20),
    );
  const unknown = assets.filter((x) => !x.owner).length;
  return (
    integrityAlert() +
    `<div class="four">
 ${metric(21, t("Assets", "Actifs"), assets.length, t("Distinct records", "Fiches distinctes"), "blue")}
 ${metric(8, t("Sources", "Sources"), networkFiles().length, t("Saved originals", "Originaux conservés"))}
 ${metric(7, t("Unassigned", "Non attribués"), unknown, t("Owner unknown", "Responsable inconnu"), "amber")}
 ${metric(5, t("Business critical", "Criticité maximale"), assets.filter((x) => x.criticality === "critical").length, t("Auditor confirmed", "Confirmé par l’auditeur"), "red")}</div>` +
    box(
      t("Observed devices", "Appareils observés"),
      `<div class="row toolbar">${search()}
 ${select("sourceFilter", t("Latest source", "Dernière source"), [
   ["", t("All sources", "Toutes les sources")],
   ["local", assetSource("local")],
   ["nmap", "Nmap XML"],
 ])}
 ${select("criticalityFilter", t("Business criticality", "Criticité métier"), [["", t("All levels", "Tous les niveaux")], ...businessOptions()])}
 ${btn(titles()[11], "page:11", "mini", 20)}</div><div id="assetRows" class="stack"></div>` +
        hint(
          t(
            "Records use the latest import. Matches use MAC, or the same addresses and hostname when MAC is unknown. Confirm identity before assigning an owner.",
            "La dernière importation est affichée. Le rapprochement utilise la MAC ou, à défaut, les mêmes adresses et le nom d’hôte. Vérifiez l’identité avant attribution.",
          ),
        ),
    ) +
    box(
      t("Export inventory", "Exporter l’inventaire"),
      `<div class="row toolbar">${select(
        "assetMode",
        t("Disclosure", "Diffusion"),
        [
          ["strict", disclosure("strict")],
          ["none", disclosure("none")],
        ],
      )}${btn("JSON", "inventory_export:json", "mini", 16)}${btn("CSV", "inventory_export:csv", "mini", 16)}</div>` +
        hint(
          t(
            "Exports include all assets. Strict mode omits addresses, hostnames, owners, notes, device labels, dates and hashes.",
            "L’export inclut tous les actifs. Le masquage strict exclut adresses, noms, responsables, notes, types, dates et empreintes.",
          ),
        ),
    )
  );
}

function renderAssets() {
  const source = $("[name=sourceFilter]").value,
    level = $("[name=criticalityFilter]").value;
  const rows = assetList().filter(
    (x) =>
      (!level || x.criticality === level) &&
      (!source || x.history.at(-1).source === source),
  );
  const area = $("#assetRows");
  const stateName = (k) =>
    k === "local"
      ? assetSource(k)
      : k === "up"
        ? t("Up at observation", "Actif lors du relevé")
        : L("unknown");
  const refs = new Map(networkFiles().map((f) => [f.key, f]));
  area.innerHTML = rows.length
    ? table(
        [
          t("Host / IP address", "Hôte / Adresse IP"),
          "MAC",
          t("Confirmed type", "Type confirmé"),
          t("Owner", "Responsable"),
          t("Criticality", "Criticité"),
          t("Source / observed", "Source / observation"),
          t("Review", "Revue"),
        ],
        rows.map((x) => {
          const last = x.history.at(-1);
          const history = x.history
            .slice()
            .reverse()
            .map(
              (h) =>
                `<p>${known(h.hostname)} · ${known(h.ips.join(", "))}<br>${known(h.mac)} · ${stateName(h.status)}<br>${observedAt(h)} · ${known(refs.get(h.ref)?.original_name || assetSource(h.source))} ${badge(a.integrity[h.ref])}</p>`,
            )
            .join("");
          return [
            `<b>${known(last.hostname)}</b><small>${known(last.ips.join(", "))}</small>`,
            known(last.mac),
            known(x.device),
            known(x.owner),
            badge(x.criticality, business(x.criticality)),
            `<b>${assetSource(last.source)}</b><small>${observedAt(last)}</small><details><summary>${t("Observations", "Observations")} · ${x.history.length}</summary>${history}<p>${esc(x.notes)}</p></details>`,
            btn(t("Edit", "Modifier"), "annotate:" + x.id, "mini"),
          ];
        }),
      )
    : hint(
        t(
          "No matching assets. Adjust the filters.",
          "Aucun actif correspondant. Modifiez les filtres.",
        ),
      );
  area.querySelectorAll(".scroll").forEach((el) => paginate(el));
}
function editAsset(key) {
  const x = a.assets[key],
    last = x.history.at(-1);
  modal(
    t("Review asset", "Revue de l’actif"),
    hint(known(last.hostname) + " · " + known(last.ips.join(", "))) +
      `<div class="form">${field("device", t("Confirmed device type", "Type d’appareil confirmé"), 'maxlength="80"', x.device)}
 ${field("owner", t("Asset owner", "Responsable de l’actif"), 'maxlength="120"', x.owner)}
 ${select("criticality", t("Business criticality", "Criticité métier"), businessOptions(), x.criticality)}
 ${area("notes", t("Inventory notes", "Notes d’inventaire"), x.notes)}</div>`,
    "asset_edit",
    t("Save asset", "Enregistrer l’actif"),
  );
  $("#modal").dataset.key = key;
}
