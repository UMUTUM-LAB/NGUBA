// Envoi facultatif des activités : celle des Réglages reste décochée tant que
// l'utilisateur n'a pas vu le rapport exact et accepté.
(() => {
  const box = $("#act-on"), modal = $("#act-modal"), dateOf = (s) => new Date(s * 1000).toLocaleDateString("fr-FR");
  let info = null, showing = false;

  /** Le rapport tel qu'il part, champ par champ. */
  const raw = (r) => JSON.stringify(r, null, 2);
  const plural = (n, one, many) => `${n} ${n > 1 ? many : one}`;

  async function load() {
    try { info = await invoke("activity_overview", undefined, 10000); } catch { return; }
    document.querySelectorAll("[data-act-open]").forEach((e) => { e.hidden = !info.open; });
    box.checked = info.enabled;
    $("#act-verdict").textContent = info.enabled ? "Activé" : "Désactivé";
    $("#act-verdict").dataset.v = info.enabled ? "ok" : "idle";
    const next = info.next * 1000 > Date.now() ? `le ${dateOf(info.next)}` : "dans les prochaines heures";
    $("#act-state").textContent = !info.enabled ? "Rien n'est envoyé."
      : (info.last_sent ? `Dernier envoi le ${dateOf(info.last_sent)}. ` : "Aucun envoi pour le moment. ") + `Prochain envoi ${next}, si l'ordinateur est connecté.`;
    $("#btn-act-last").hidden = !info.last_report;
  }

  function open(report, asking) {
    $("#act-title").textContent = asking ? "Envoyer vos activités à NGUBA ?" : "Dernier rapport envoyé";
    $("#act-explain").hidden = $("#act-yes").hidden = !asking;
    $("#act-no").textContent = asking ? "Ne rien envoyer" : "Fermer";
    const kinds = report.alertes.length, choices = report.decisions.length;
    $("#act-count").textContent = `${asking ? "Voici le premier rapport, en entier" : "Voici ce qui a été envoyé"} : du ${report.du.split("-").reverse().join("/")} au ${report.au.split("-").reverse().join("/")}, ${plural(kinds, "sorte d'alerte", "sortes d'alertes")} et ${plural(choices, "alerte jugée fausse", "alertes jugées fausses")}.`;
    $("#act-raw").textContent = raw(report);
    showMsg($("#act-msg"), "", false);
    modal.hidden = false;
    $("#act-raw").scrollTop = 0;
    $("#act-no").focus({ preventScroll: true });
    modal.firstElementChild.scrollTop = 0;
  }
  const close = () => { modal.hidden = true; };

  /** Montre le rapport et demande l'accord. */
  async function ask() {
    if (showing) return;
    showing = true;
    try { open(await invoke("activity_preview", undefined, 60000), true); } catch (e) { showMsg($("#set-msg"), errText(e), true); }
    showing = false;
  }
  window.askActivity = async () => { await load(); if (info && info.open && !info.enabled) ask(); };

  box.addEventListener("change", async () => {
    if (box.checked) { box.checked = false; ask(); return; }
    try {
      await invoke("activity_set", { enabled: false }, 40000);
      showMsg($("#set-msg"), "Envoi arrêté. Ce qui attendait a été effacé.", false);
    } catch (e) { showMsg($("#set-msg"), errText(e), true); }
    load();
  });
  $("#act-yes").addEventListener("click", async () => {
    const b = $("#act-yes");
    b.disabled = true;
    try {
      await invoke("activity_set", { enabled: true }, 40000);
      showMsg($("#act-msg"), "Envoi…", false);
      try {
        await invoke("activity_send", undefined, 60000);
        showMsg($("#set-msg"), "Merci ! Votre rapport est envoyé.", false);
      } catch (e) { showMsg($("#set-msg"), "Accord enregistré. " + errText(e), true); }
      close();
    } catch (e) { showMsg($("#act-msg"), errText(e), true); }
    b.disabled = false;
    load();
  });
  $("#act-no").addEventListener("click", close);
  modal.addEventListener("click", (e) => { if (e.target === modal) close(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !modal.hidden) close(); });
  $("#btn-act-last").addEventListener("click", () => open(info.last_report, false));
  document.querySelector('.nav[data-view="settings"]').addEventListener("click", load);
  T.event.listen("activity-sent", load);
  load();
})();
