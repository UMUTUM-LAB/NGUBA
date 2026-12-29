// Transforme docs/manuel-*.md en pages web : site/manuel/ordinateur.html et site/manuel/telephone.html.
// Usage : node site/manuel.mjs (aucune dépendance). Le dossier site/manuel/ n'est pas gardé dans git.
// Seules les écritures Markdown utilisées par les manuels sont comprises : titres, paragraphes, listes
// (deux niveaux), tableaux, images, encadrés « > », gras, code et liens. Le reste arrête la construction.
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SITE = dirname(fileURLToPath(import.meta.url));
const DOCS = join(SITE, "..", "docs");
const SORTIE = join(SITE, "manuel");
const DEPOT = "https://github.com/UMUTUM-LAB/NGUBA/blob/main/docs/";
const WEB = "https://umutum-lab.github.io/NGUBA/";
const PAGES = [
  { source: "manuel-utilisateur.md", page: "ordinateur.html", onglet: "Ordinateur" },
  { source: "manuel-android.md", page: "telephone.html", onglet: "Téléphone" },
];

// Échappe le HTML et rend insécables les espaces de la ponctuation française.
const ech = (t) => t.replace(/ (?=[:;?!»])/g, "\u00a0").replace(/« /g, "«\u00a0").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const ancre = (t) => t.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, "").trim().replace(/\s/g, "-");
const estTelephone = (src) => src.startsWith("images/android/");

function tailleJpeg(chemin) {
  const b = readFileSync(chemin);
  for (let i = 2; i < b.length; ) {
    const type = b[i + 1], long = b.readUInt16BE(i + 2);
    if (type >= 0xc0 && type <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(type)) return [b.readUInt16BE(i + 7), b.readUInt16BE(i + 5)];
    i += 2 + long;
  }
  throw new Error(`taille illisible : ${chemin}`);
}

function lien(url, ancres) {
  if (url.startsWith("#")) {
    ancres.push(url.slice(1));
    return url;
  }
  if (url.startsWith(WEB)) return "../" + url.slice(WEB.length);
  if (/^https:\/\//.test(url)) return url;
  const p = PAGES.find((x) => x.source === url);
  if (p) return p.page;
  if (!existsSync(join(DOCS, url))) throw new Error(`lien introuvable : ${url}`);
  return DEPOT + url;
}

function image(alt, src, ctx) {
  const chemin = join(DOCS, src);
  const [l, h] = tailleJpeg(chemin);
  const nom = (estTelephone(src) ? "tel-" : "pc-") + basename(src);
  copyFileSync(chemin, join(SORTIE, "images", nom));
  const img = `<img loading="lazy" src="images/${nom}" width="${l}" height="${h}" alt="${ech(alt)}">`;
  return `<a class="${estTelephone(src) ? "tel" : "ecran"}" href="images/${nom}"${alt ? "" : ` aria-label="Agrandir l'image"`}>${img}</a>`;
}

function texte(t, ctx) {
  const codes = [];
  t = t.replace(/`([^`]+)`/g, (_, c) => `\u0000${codes.push(`<code>${ech(c)}</code>`) - 1}\u0000`);
  t = ech(t)
    .replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, (_, a, s) => image(a, s, ctx))
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, a, u) => `<a href="${ech(lien(u, ctx.ancres))}">${a}</a>`)
    .replace(/\*\*(.+?)\*\*/gs, "<strong>$1</strong>");
  if (/\*\*|\]\(/.test(t)) throw new Error(`écriture non comprise : ${t.slice(0, 90)}`);
  return t.replace(/\u0000(\d+)\u0000/g, (_, i) => codes[i]);
}

function liste(lignes, ctx) {
  // Un élément commence par « - » ou « 1. » ; les lignes en retrait forment la sous-liste.
  const ordonnee = /^\d/.test(lignes[0]);
  const items = [];
  for (const l of lignes) {
    const m = l.match(/^(?:-|\d+\.)\s+(.*)$/);
    if (m) items.push({ t: m[1], sous: [] });
    else items.at(-1).sous.push(l);
  }
  const html = items.map(({ t, sous }) => {
    const retrait = sous.length ? sous[0].match(/^\s*/)[0].length : 0;
    const s = sous.map((x) => x.slice(retrait));
    return `<li>${texte(t, ctx)}${s.length ? "\n" + liste(s, ctx) : ""}</li>`;
  });
  return ordonnee ? `<ol>\n${html.join("\n")}\n</ol>` : `<ul>\n${html.join("\n")}\n</ul>`;
}

function tableau(lignes, ctx) {
  const cel = (l) => l.replace(/^\||\|$/g, "").split("|").map((c) => texte(c.trim(), ctx));
  const tete = cel(lignes[0]);
  const corps = lignes.slice(2).map(cel);
  const images = corps.flat().some((c) => c.includes("<img"));
  if (images) return `<div class="trio">${tete.map((t, i) => `<figure>${corps.map((r) => r[i]).join("")}<figcaption>${t}</figcaption></figure>`).join("")}</div>`;
  return `<table><thead><tr>${tete.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>\n${corps
    .map((r) => `<tr>${r.map((c, i) => `<td data-t="${tete[i].replace(/<[^>]+>/g, "")}">${c}</td>`).join("")}</tr>`).join("\n")}\n</tbody></table>`;
}

function convertir(md) {
  const m = md.replace(/\r/g, "").match(/^---\n(.*?)\n---\n(.*)$/s);
  const meta = Object.fromEntries(m[1].split("\n").map((l) => l.match(/^(\w+):\s*"?(.*?)"?$/).slice(1)));
  const ctx = { ancres: [] };
  const titres = [];
  const sections = [{ html: [], tel: null }];
  for (const bloc of m[2].split(/\n{2,}/).map((b) => b.replace(/^\n+|\s+$/g, "")).filter(Boolean)) {
    const lignes = bloc.split("\n");
    const s = sections.at(-1);
    const titre = bloc.match(/^(#{1,2}) (.+)$/);
    const seule = bloc.match(/^!\[([^\]]*)\]\(([^)\s]+)\)$/);
    if (titre) {
      const niveau = titre[1].length + 1, id = ancre(titre[2]);
      if (titres.some((t) => t.id === id)) throw new Error(`titre en double : ${titre[2]}`);
      titres.push({ niveau, id, t: ech(titre[2]) });
      sections.push({ html: [`<h${niveau} id="${id}">${ech(titre[2])}</h${niveau}>`], tel: null });
    } else if (seule) {
      const img = image(seule[1], seule[2], ctx);
      if (estTelephone(seule[2])) s.tel = img;
      else s.html.push(`<figure>${img}<figcaption>${ech(seule[1])}</figcaption></figure>`);
    } else if (/^\|/.test(bloc)) s.html.push(tableau(lignes, ctx));
    else if (/^(-|\d+\.) /.test(bloc)) s.html.push(liste(lignes, ctx));
    else if (/^> /.test(bloc)) s.html.push(`<div class="encadre"><p>${texte(lignes.map((l) => l.replace(/^> ?/, "")).join("\n"), ctx)}</p></div>`);
    else if (/^(#|```|\s|<)/.test(bloc)) throw new Error(`écriture non comprise : ${bloc.slice(0, 90)}`);
    else {
      // « **Question ?** » suivie de sa réponse à la ligne.
      const q = bloc.match(/^\*\*([^*]+)\*\*\n([\s\S]+)$/);
      s.html.push(q ? `<h3 class="question">${ech(q[1])}</h3>\n<p>${texte(q[2], ctx)}</p>` : `<p>${texte(bloc, ctx)}</p>`);
    }
  }
  for (const a of ctx.ancres) if (!titres.some((t) => t.id === a)) throw new Error(`titre introuvable : #${a}`);
  const corps = sections.filter((s) => s.html.length)
    .map((s) => (s.tel ? `<div class="cote"><div>${s.html.join("\n")}</div>${s.tel}</div>` : s.html.join("\n"))).join("\n");
  const plan = [];
  for (const t of titres) t.niveau === 2 ? plan.push({ ...t, sous: [] }) : plan.at(-1).sous.push(t);
  return { meta, corps, plan };
}

const accueil = readFileSync(join(SITE, "index.html"), "utf8");
const LOGO = accueil.match(/<a class="marque"[^>]*>(<svg.*?<\/svg>)/s)[1];
const PIED = accueil.match(/<footer.*?<\/footer>/s)[0].replace(/href="manuel\//g, 'href="');

const page = (p, { meta, corps, plan }) => {
  const sommaire = `<ul>\n${plan.map((t) => `<li><a href="#${t.id}">${t.t}</a>${t.sous.length ? `<ul>${t.sous.map((s) => `<li><a href="#${s.id}">${s.t}</a></li>`).join("")}</ul>` : ""}</li>`).join("\n")}\n</ul>`;
  return `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${ech(meta.title)}</title>
<meta name="description" content="Installer Nguba, lancer une analyse, comprendre une alerte et régler les problèmes courants. ${ech(meta.subtitle)}.">
<link rel="icon" href="../logo.svg" type="image/svg+xml">
<link rel="stylesheet" href="../manuel.css">
</head>
<body>
<header class="sur"><div class="large">
<nav aria-label="Menu"><a class="marque" href="../">${LOGO}Nguba</a><a href="../#contact">Contact</a><a href="../#telecharger">Télécharger</a></nav>
<h1>${ech(meta.title)}</h1>
<p>${ech(meta.subtitle)}</p>
<div class="onglets" role="navigation" aria-label="Choisir le manuel">${PAGES.map((x) => `<a href="${x.page}"${x === p ? ' aria-current="page"' : ""}>${x.onglet}</a>`).join("")}</div>
</div></header>
<div class="large corps">
<details class="plan" open><summary>Sommaire</summary>
<nav aria-label="Sommaire">${sommaire}</nav></details>
<main>
${corps}
</main>
</div>
${PIED}
<a class="retour" href="#" aria-label="Revenir en haut">↑</a>
<script>
{
const plan=document.querySelector('.plan'),petit=matchMedia('(max-width:960px)');
const regler=()=>{plan.open=!petit.matches};regler();petit.addEventListener('change',regler);
plan.addEventListener('click',e=>{if(petit.matches&&e.target.closest('a'))plan.open=false});
}
</script>
</body>
</html>
`;
};

mkdirSync(join(SORTIE, "images"), { recursive: true });
for (const p of PAGES) {
  writeFileSync(join(SORTIE, p.page), page(p, convertir(readFileSync(join(DOCS, p.source), "utf8"))));
  console.log(`manuel/${p.page}`);
}
writeFileSync(join(SORTIE, "index.html"), `<!DOCTYPE html><html lang="fr"><meta charset="utf-8"><title>Mode d'emploi de Nguba</title><meta http-equiv="refresh" content="0;url=../#manuel"><a href="../#manuel">Mode d'emploi de Nguba</a></html>\n`);
