// Vue « Analyse hors ligne » : Microsoft Defender hors ligne et clé USB de secours.
(() => {
  const go = (n) => (n >= 1e9 ? Math.round(n / 1e9) + " Go" : Math.round(n / 1e6) + " Mo");
  const STEP = { download: "Téléchargement et contrôle", format: "Formatage de la clé", write: "Copie des fichiers", check: "Relecture de contrôle", done: "Terminé" };
  let disks = [];
  let working = false;

  /** Premier clic : demande confirmation. Renvoie `true` au second. */
  function confirmed(btn, question) {
    if (btn.dataset.confirm) {
      delete btn.dataset.confirm;
      btn.textContent = btn.dataset.label;
      return true;
    }
    btn.dataset.label = btn.textContent;
    btn.dataset.confirm = "1";
    btn.textContent = question;
    setTimeout(() => { if (btn.dataset.confirm) { delete btn.dataset.confirm; btn.textContent = btn.dataset.label; } }, 7000);
    return false;
  }

  function renderDefender(d) {
    const ob = d.obstacle;
    $("#off-def-obstacle").hidden = !ob;
    if (ob) $("#off-def-obstacle").innerHTML = `<strong>${esc(ob.title)}</strong><p>${esc(ob.advice)}</p>`;
    $("#off-def-go").disabled = !!ob || !!d.error;
    $("#off-def-bl").hidden = !d.bitlocker || !!ob;
    if (d.error) showMsg($("#off-def-msg"), "État de Microsoft Defender illisible : " + d.error, true);
  }

  function renderLast(o) {
    const blocks = [];
    const s = o.state || {}, out = o.outcome;
    if (s.defender_started && out) {
      let text;
      if (!out.restarted) text = "Lancée, mais le PC n'a pas encore redémarré.";
      else if (out.found.length) text = `Depuis, Microsoft Defender a signalé ${out.found.length} menace(s) :<ul>${out.found.map((f) => `<li><strong>${esc(f.name)}</strong> ${f.resources.map(esc).join(", ")}</li>`).join("")}</ul>`;
      else if (out.ran) text = "Elle a eu lieu, et Microsoft Defender n'a rien signalé depuis.";
      else text = "Le PC a redémarré et Microsoft Defender n'a rien signalé. Windows ne confirme pas que l'analyse est allée au bout : si l'écran de Defender n'est pas apparu, utilisez la clé de secours.";
      blocks.push(`<h3>Microsoft Defender, ${fmtDate(s.defender_started)}</h3><div>${text}</div>`);
    }
    const k = s.key_scan;
    if (k) {
      blocks.push(`<h3>Clé de secours, ${fmtDate(k.finished)}</h3><div>${k.complete ? "" : "Analyse arrêtée avant la fin. "}${Number(k.scanned).toLocaleString("fr-FR")} fichiers analysés, ${k.threats} menace(s), ${k.quarantined} en quarantaine.${k.threats ? ' <button class="link" data-goto-q>Voir la quarantaine</button>' : ""}</div>`);
    }
    $("#off-last").hidden = !blocks.length;
    $("#off-last-body").innerHTML = blocks.join("");
  }

  function renderBoot(b) {
    let why = "";
    if (/arm/i.test(b.arch)) why = "<strong>PC à processeur ARM</strong><p>La clé de secours ne démarre pas encore sur ces PC.</p>";
    else if (/legacy/i.test(b.firmware)) why = "<strong>Ancien mode de démarrage</strong><p>Ce PC démarre en mode BIOS, que la clé ne gère pas. Elle fonctionnera sur un PC plus récent.</p>";
    $("#off-key-boot").hidden = !why;
    $("#off-key-boot").innerHTML = why;
  }

  const chosen = () => disks[Number(($("#off-keys input:checked") || {}).value ?? -1)];

  function renderKeys() {
    const before = chosen();
    $("#off-keys").innerHTML = disks.length
      ? disks.map((x, i) => {
        const d = x.disk;
        const vols = d.volumes.map((v) => `${v.letter} ${v.label || "sans nom"} (${go(v.size - v.free)} utilisés)`).join(", ");
        const info = x.too_small ? "Trop petite : il faut au moins 1 Go." : x.rescue ? "Déjà une clé de secours." : vols || "Vide ou illisible.";
        const on = before ? before.disk.number === d.number && before.disk.model === d.model : false;
        return `<label class="off-key"><input type="radio" name="off-key" value="${i}" ${x.too_small ? "disabled" : ""} ${on ? "checked" : ""}><div><strong>${esc(d.model)}</strong> ${go(d.size)}<small>${esc(info)}</small></div></label>`;
      }).join("")
      : '<p class="muted">Aucune clé USB branchée. Branchez-en une d\'au moins 1 Go, puis cliquez sur « Actualiser ».</p>';
    renderActions();
  }

  function renderActions() {
    const c = chosen();
    $("#off-key-create").disabled = working || !c;
    $("#off-key-create").textContent = c && c.rescue ? "Mettre la clé à jour" : "Créer la clé de secours";
    $("#off-key-erase").hidden = !(c && c.rescue);
    $("#off-key-erase").disabled = working;
    $("#off-key-boot-box").hidden = !disks.some((x) => x.rescue);
  }

  async function loadKeys() {
    try {
      disks = await invoke("offline_key_disks", undefined, 30000);
      renderKeys();
    } catch (e) {
      $("#off-keys").innerHTML = "";
      showMsg($("#off-key-msg"), "Recherche des clés impossible : " + errText(e), true);
    }
  }

  async function load() {
    loadKeys();
    try {
      const o = await invoke("offline_overview", undefined, 60000);
      renderDefender(o.defender);
      renderLast(o);
      renderBoot(o.boot);
    } catch (e) {
      showMsg($("#off-def-msg"), errText(e), true);
    }
  }
  window.loadOffline = load;

  $("#off-def-go").addEventListener("click", async (ev) => {
    const b = ev.currentTarget;
    if (!confirmed(b, "Documents enregistrés ? Redémarrer")) return;
    b.disabled = true;
    showMsg($("#off-def-msg"), "Windows va vous demander l'autorisation administrateur, puis le PC redémarrera.", false);
    try {
      showMsg($("#off-def-msg"), await invoke("offline_defender_start", { suspendBitlocker: $("#off-bl-on").checked }, 0), false);
    } catch (e) {
      showMsg($("#off-def-msg"), errText(e), true);
      b.disabled = false;
    }
  });

  async function write(action, btn) {
    const c = chosen();
    if (!c || working) return;
    if (!confirmed(btn, `Tout effacer sur ${c.disk.model} ?`)) return;
    working = true;
    renderActions();
    document.querySelectorAll("#off-keys input").forEach((i) => (i.disabled = true));
    showMsg($("#off-key-msg"), "Windows va vous demander l'autorisation administrateur. Ne débranchez pas la clé.", false);
    const creating = action === "creer-cle";
    const started = Date.now();
    const poll = setInterval(async () => {
      if (!creating || Date.now() - started < 3000) return;
      try {
        const p = await invoke("offline_key_progress");
        if (!working || !STEP[p.step]) return;
        $("#off-progress").hidden = false;
        $("#off-progress span").textContent = `${STEP[p.step]}${p.step === "format" ? "…" : ` : ${p.percent} %`}`;
        $("#off-progress i").style.width = p.percent + "%";
      } catch (_) {}
    }, 700);
    try {
      showMsg($("#off-key-msg"), await invoke("offline_key_write", { action, number: c.disk.number, size: c.disk.size, model: c.disk.model }, 0), false);
    } catch (e) {
      showMsg($("#off-key-msg"), errText(e), true);
    }
    clearInterval(poll);
    working = false;
    $("#off-progress").hidden = true;
    await loadKeys();
  }

  $("#off-key-create").addEventListener("click", (ev) => write("creer-cle", ev.currentTarget));
  $("#off-key-erase").addEventListener("click", (ev) => write("vider-cle", ev.currentTarget));
  $("#off-keys").addEventListener("change", renderActions);
  $("#off-key-refresh").addEventListener("click", loadKeys);
  $("#off-key-reboot").addEventListener("click", async (ev) => {
    if (!confirmed(ev.currentTarget, "Documents enregistrés ? Redémarrer")) return;
    try {
      await invoke("offline_key_reboot");
      showMsg($("#off-key-msg"), "Le PC redémarre. Choisissez « Utiliser un périphérique », puis la clé USB.", false);
    } catch (e) {
      showMsg($("#off-key-msg"), errText(e), true);
    }
  });
  $("#btn-offline").addEventListener("click", () => show("offline"));
  $("#off-back").addEventListener("click", () => show("scan"));
  $("#view-offline").addEventListener("click", (ev) => {
    const b = ev.target.closest("[data-link]");
    if (b) invoke("open_about_link", { id: b.dataset.link }).catch(() => {});
  });
})();
