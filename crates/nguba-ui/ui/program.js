// Fiche d'un programme signalé : ce que l'on en sait, l'avis de Nguba, et les
// actions possibles. Ouverte par le bouton « Que faire ? » de chaque alerte.
(() => {
  const FULL = /^([a-z]:[\\/]|\/)/i;
  const size = (n) => (n >= 1048576 ? (n / 1048576).toFixed(1).replace(".", ",") + " Mo" : Math.max(1, Math.round(n / 1024)) + " Ko");
  let cur = null; // { path, cmd, details }
  let turn = 0;

  /** Programme visé par une alerte : [chemin, commande], ou null. */
  function target(e) {
    switch (e.event) {
      case "threat": case "risky_file": return [e.path, ""];
      case "exploit_behavior": return e.culprit ? [e.culprit, ""] : [e.image, e.cmdline || ""];
      case "behavior": case "script_threat": case "decoy_touched": return [e.image, ""];
      case "new_program_online": case "exfiltration_suspected": return [e.exe, ""];
      default: return null;
    }
  }
  const button = (path, cmd = "") => (path && FULL.test(path) ? `<button class="btn small what-btn" data-prog="${esc(path)}" data-cmd="${esc(cmd)}">Que faire ?</button>` : "");
  /** Bouton à ajouter sous une alerte du journal. */
  window.whatToDo = (e) => {
    if (e.quarantine_id) return '<button class="btn small what-btn" data-goto-q>Voir la quarantaine</button>';
    const t = target(e);
    return t ? button(...t) : "";
  };
  window.whatToDoPath = button;

  function facts(d) {
    const rows = [];
    const add = (k, ...v) => { const l = v.filter(Boolean); if (l.length) rows.push(`<dt>${k}</dt>${l.map((x) => `<dd>${x}</dd>`).join("")}`); };
    const list = (l) => (l.length > 1 ? `<ul>${l.map((x) => `<li>${x}</li>`).join("")}</ul>` : l[0]);
    if (d.exists) add("Éditeur", esc(d.signature_label));
    const said = [d.declared_product, d.declared_company].filter(Boolean).map(esc).join(", ");
    if (said) add("Se présente comme", `${said}${d.signature.status === "signed" ? "" : ' <span class="muted">(écrit par son auteur, non vérifié)</span>'}`);
    if (d.detections.length) add("Reconnu par", list(d.detections.map((x) => esc(x.description || x.rule))));
    if (d.risk_score !== null) add("Score de risque", `<b>${d.risk_score}/100</b>`, d.risk_reasons.length ? list(d.risk_reasons.slice(0, 6).map(esc)) : "");
    if (d.exists) add("Arrivé le", `${fmtDate(d.created)}${d.modified && d.modified !== d.created ? ` <span class="muted">(contenu daté du ${fmtDate(d.modified)})</span>` : ""}`);
    if (d.startup.length) add("Démarre tout seul", list(d.startup.map((e) => `${esc(e.location)}${e.trigger ? ` <span class="muted">(${esc(e.trigger)})</span>` : ""}${e.enabled ? "" : ' <span class="tag ok">désactivé</span>'}`)));
    if (d.processes.length) add("En cours", list(d.processes.map((p) => `${esc(p.name)} <span class="muted">(processus ${p.pid}, lancé par ${esc(p.parent || "un programme terminé")})</span>${p.command ? `<div class="mono">${esc(p.command)}</div>` : ""}`)));
    else if (d.exists) add("En cours", d.admin ? "Non" : 'Non, ou sous un autre compte de Windows');
    if (d.remotes.length) add("Connecté à", list(d.remotes.slice(0, 8).map(esc)));
    if (d.listens.length) add("Attend des connexions", `port ${d.listens.join(", ")}`);
    if (d.exists) add("Taille", size(d.size));
    if (d.sha256) add("Empreinte SHA-256", `<span class="mono">${esc(d.sha256)}</span>`);
    return `<dl class="pg-facts">${rows.join("")}</dl>`;
  }

  function actions(d) {
    const b = (act, label, help, cls = "") => `<div class="pg-act"><button class="btn small ${cls}" data-pg="${act}">${label}</button><small>${help}</small></div>`;
    const out = [];
    for (const l of d.libraries) out.push(`<div class="pg-act"><button class="btn small primary" data-prog="${esc(l)}" data-cmd="">Examiner ${esc(baseName(l))}</button><small>C'est ce fichier que l'outil de Windows exécute.</small></div>`);
    if (d.exists && !d.refusal) {
      const strong = d.advice.action === "quarantine";
      out.push(b("quarantine", "Mettre en quarantaine", "Le retire de l'ordinateur et de son démarrage. Vous pourrez le restaurer, ou le supprimer pour de bon depuis la quarantaine.", strong ? "primary" : ""));
      if (d.processes.length) out.push(b("stop", "Arrêter", "Le ferme maintenant. Il peut être relancé."));
    }
    if (d.exists && !d.refusal && /\.exe$/i.test(d.path)) {
      out.push(d.blocked ? b("unblock", "Rendre Internet", "Il est coupé d'Internet par le pare-feu.") : b("block", "Couper d'Internet", "Il reste installé, mais ne peut plus envoyer ni recevoir de données."));
    }
    if (d.exists && !d.refusal && !d.allowed && d.sha256 && d.signature.status !== "signed" && !d.detections.length) {
      out.push(b("allow", "C'est mon programme", "Seulement si vous le connaissez. Une nouvelle version devra être autorisée de nouveau."));
    }
    if (!d.exists) out.push('<div class="pg-act"><button class="btn small" data-goto-q>Voir la quarantaine</button><small>Pour le restaurer ou le supprimer définitivement.</small></div>');
    if (d.refusal && d.exists) out.push(`<p class="muted small-text">Nguba ne propose pas de l'enlever : ${esc(d.refusal)}.</p>`);
    return `<div class="pg-acts">${out.join("")}</div>`;
  }

  function render() {
    const d = cur.details;
    $("#pg-title").textContent = d.name;
    $("#pg-path").textContent = d.path;
    $("#pg-body").innerHTML = `<div class="pg-advice" data-v="${esc(d.advice.level)}"><strong>${esc(d.advice.title)}</strong><p>${esc(d.advice.text)}</p></div>${actions(d)}${facts(d)}`;
    $("#pg-admin").hidden = !!d.admin;
  }

  async function open(path, cmd, admin = false) {
    const mine = ++turn;
    cur = { path, cmd, details: null };
    $("#pg-modal").hidden = false;
    $("#pg-admin").hidden = true;
    showMsg($("#pg-msg"), "", false);
    $("#pg-title").textContent = baseName(path);
    $("#pg-path").textContent = path;
    $("#pg-body").innerHTML = '<p class="muted">Examen du programme…</p>';
    $("#pg-close").focus();
    try {
      const d = await invoke("program_details", { path, cmdline: cmd, admin }, admin ? 0 : 60000);
      if (mine !== turn) return;
      cur.details = d;
      render();
    } catch (e) {
      if (mine !== turn) return;
      $("#pg-body").innerHTML = "";
      showMsg($("#pg-msg"), "Examen impossible : " + errText(e), true);
      $("#pg-admin").hidden = false;
    }
  }
  const close = () => { turn++; $("#pg-modal").hidden = true; };

  async function act(btn) {
    // Confirmation en deux clics, comme dans la quarantaine.
    if (!btn.dataset.confirm) {
      const label = btn.textContent;
      btn.dataset.confirm = "1";
      btn.textContent = "Confirmer ?";
      setTimeout(() => { if (btn.isConnected && !btn.disabled) { delete btn.dataset.confirm; btn.textContent = label; } }, 5000);
      return;
    }
    const d = cur.details, a = btn.dataset.pg, mine = turn;
    document.querySelectorAll("#pg-body button").forEach((x) => (x.disabled = true));
    showMsg($("#pg-msg"), "Windows va vous demander l'autorisation administrateur.", false);
    let text, bad = false;
    try {
      text = a === "block" || a === "unblock"
        ? await invoke("firewall_set", { program: d.path, block: a === "block" }, 0)
        : await invoke("program_action", { path: d.path, action: a, sha256: d.sha256 }, 0);
    } catch (e) {
      text = errText(e);
      bad = true;
    }
    if (mine !== turn) return;
    if (!bad) await open(d.path, "");
    else document.querySelectorAll("#pg-body button").forEach((x) => (x.disabled = false));
    showMsg($("#pg-msg"), text || "Terminé.", bad);
  }

  document.addEventListener("click", (ev) => {
    const t = ev.target.closest("[data-prog],[data-pg],[data-goto-q]");
    if (!t) return;
    ev.stopPropagation();
    if (t.dataset.pg) return act(t);
    if (t.dataset.prog) return open(t.dataset.prog, t.dataset.cmd || "");
    close();
    show("quarantine");
  });
  $("#pg-close").addEventListener("click", close);
  $("#pg-admin").addEventListener("click", () => cur && open(cur.details ? cur.details.path : cur.path, cur.details ? "" : cur.cmd, true));
  $("#pg-modal").addEventListener("click", (ev) => { if (ev.target.id === "pg-modal") close(); });
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && !$("#pg-modal").hidden) close(); });
})();
