// Page de lecture. Le code reste dans l'onglet, jamais dans l'adresse. Le
// contenu des rapports vient d'inconnus : il est toujours écrit comme du texte.

const CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-NONCE'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

const HTML = `<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="robots" content="noindex"><title>Activités reçues par NGUBA</title>
<style>
:root{color-scheme:light dark}
body{font:16px/1.5 system-ui,sans-serif;max-width:1000px;margin:0 auto;padding:24px 16px}
form{display:flex;gap:8px;flex-wrap:wrap}input,button{font:inherit;padding:8px 12px}input{flex:1;min-width:220px}
table{border-collapse:collapse;width:100%;font-size:14px;margin:8px 0 28px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #8884;overflow-wrap:anywhere;vertical-align:top}
td:last-child,th:last-child{text-align:right}.t{overflow-x:auto}
</style></head><body>
<h1>Activités reçues par NGUBA</h1>
<form id="f"><input id="c" type="password" autocomplete="current-password" placeholder="Code de lecture" aria-label="Code de lecture" required><button>Voir les rapports</button></form>
<p id="m" role="status"></p>
<div id="r" hidden>
<button id="d">Télécharger tous les rapports</button>
<h2>Jugé faux par les utilisateurs</h2><div class="t"><table id="t1"></table></div>
<h2>Alertes les plus fréquentes</h2><div class="t"><table id="t2"></table></div>
<h2>Pannes et analyses</h2><div class="t"><table id="t3"></table></div>
</div>
<script nonce="NONCE">
const $ = (i) => document.getElementById(i);
let tous = [];
function table(el, titres, lignes) {
  el.replaceChildren();
  const ligne = (cases, balise) => { const tr = el.insertRow(); for (const c of cases) { const x = document.createElement(balise); x.textContent = c; tr.append(x); } };
  ligne(titres, 'th');
  if (!lignes.length) ligne(['Rien pour le moment.'], 'td');
  lignes.slice(0, 100).forEach((l) => ligne(l, 'td'));
}
/* Additionne les lignes identiques : [colonnes, nombre]. */
function additionner(paires) {
  const m = new Map();
  for (const [l, n] of paires) { const k = JSON.stringify(l); m.set(k, (m.get(k) || 0) + n); }
  return [...m].sort((a, b) => b[1] - a[1]).map(([k, n]) => [...JSON.parse(k), n.toLocaleString('fr')]);
}
$('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('m').textContent = 'Lecture…'; $('r').hidden = true; tous = [];
  try {
    for (let apres = ''; apres !== null;) {
      const r = await fetch('/rapports?apres=' + encodeURIComponent(apres), { headers: { Authorization: 'Bearer ' + $('c').value } });
      const j = await r.json();
      if (!r.ok) throw new Error(j.message);
      tous.push(...j.rapports); apres = j.suite;
    }
  } catch (err) { $('m').textContent = err.message; return; }
  $('m').textContent = tous.length + (tous.length > 1 ? ' rapports reçus.' : ' rapport reçu.');
  table($('t1'), ['Décision', 'Règle', 'Programme', 'Fois'], additionner(tous.flatMap((r) => r.decisions.map((d) => [[d.decision, d.regles.join(', '), d.programme || ''], 1]))));
  table($('t2'), ['Alerte', 'Règle', 'Programme', 'Suite', 'Fois'], additionner(tous.flatMap((r) => r.alertes.map((a) => [[a.alerte, (a.regles || []).join(', '), a.programme || '', a.suite || ''], a.nombre]))));
  table($('t3'), ['Version', 'Quoi', 'Nombre'], additionner(tous.flatMap((r) => Object.entries(r.compteurs).map(([k, n]) => [[r.nguba, k], n]))));
  $('r').hidden = false;
});
$('d').addEventListener('click', () => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(tous, null, 1)], { type: 'application/json' }));
  a.download = 'activites-nguba.json'; a.click(); URL.revokeObjectURL(a.href);
});
</script></body></html>`;

export function page() {
  const nonce = crypto.randomUUID();
  return new Response(HTML.replaceAll('NONCE', nonce), {
    headers: {
      'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': CSP.replace('NONCE', nonce),
      'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff',
    },
  });
}
