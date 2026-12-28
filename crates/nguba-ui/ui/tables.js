/* Colonnes redimensionnables : on tire le bord droit d'un en-tête à la souris,
   double-clic sur ce bord pour revenir aux largeurs automatiques.
   Tout passe par des écouteurs communs : les tableaux créés plus tard par les
   écrans (résultats de scan, capture...) sont pris en charge sans rien ajouter. */
(() => {
  const STORE = "nguba-table-widths", EDGE = 7, MIN = 48;
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem(STORE)) || {}; } catch (_) {}
  const persist = () => { try { localStorage.setItem(STORE, JSON.stringify(saved)); } catch (_) {} };

  const heads = (t) => (t.tHead && t.tHead.rows[0] ? [...t.tHead.rows[0].cells] : []);
  const keyOf = (t) => t.id || "=" + heads(t).map((h) => h.textContent.trim()).join("|");

  function setWidths(t, widths) {
    const hs = heads(t);
    if (!Array.isArray(widths) || widths.length !== hs.length || !widths.every((w) => w >= MIN)) return;
    hs.forEach((h, i) => { h.style.width = widths[i] + "px"; });
    t.style.width = widths.reduce((a, b) => a + b, 0) + "px";
    t.classList.add("sized");
  }
  function reset(t) {
    heads(t).forEach((h) => { h.style.width = ""; });
    t.style.width = "";
    t.classList.remove("sized");
    delete saved[keyOf(t)];
    persist();
  }

  /* En-tête dont le bord droit est sous le pointeur (le bord gauche compte pour la colonne d'avant). */
  function edgeAt(ev) {
    const th = ev.target.closest && ev.target.closest("table.table > thead th");
    if (!th) return null;
    const r = th.getBoundingClientRect();
    if (r.right - ev.clientX <= EDGE) return th;
    if (ev.clientX - r.left <= EDGE) return th.previousElementSibling;
    return null;
  }

  let drag = null;
  document.addEventListener("pointermove", (ev) => {
    if (!drag) {
      document.documentElement.classList.toggle("col-edge", !!edgeAt(ev));
      return;
    }
    const w = [...drag.widths];
    w[drag.i] = Math.max(MIN, Math.round(drag.widths[drag.i] + ev.clientX - drag.x));
    drag.now = w;
    setWidths(drag.t, w);
  });
  document.addEventListener("pointerdown", (ev) => {
    const th = ev.button === 0 && edgeAt(ev);
    if (!th) return;
    ev.preventDefault(); // pas de sélection de texte
    const t = th.closest("table");
    const widths = heads(t).map((h) => Math.max(MIN, Math.round(h.getBoundingClientRect().width)));
    drag = { t, i: th.cellIndex, x: ev.clientX, widths, now: null };
    document.documentElement.classList.add("col-drag");
  });
  function end() {
    if (!drag) return;
    if (drag.now) { saved[keyOf(drag.t)] = drag.now; persist(); }
    drag = null;
    document.documentElement.classList.remove("col-drag", "col-edge");
  }
  for (const n of ["pointerup", "pointercancel"]) document.addEventListener(n, end);
  window.addEventListener("blur", end);
  document.addEventListener("dblclick", (ev) => {
    const th = edgeAt(ev);
    if (th) { ev.preventDefault(); reset(th.closest("table")); }
  });

  /* Largeurs choisies auparavant. */
  const restore = (root) => root.querySelectorAll("table.table").forEach((t) => { const w = saved[keyOf(t)]; if (w) setWidths(t, w); });
  restore(document);
  new MutationObserver((muts) => {
    for (const m of muts) for (const n of m.addedNodes) {
      if (n.nodeType !== 1 || n.tagName === "TR" || !n.firstElementChild) continue;
      if (n.matches("table.table")) restore(n.parentElement); else restore(n);
    }
  }).observe(document.body, { childList: true, subtree: true });
})();
