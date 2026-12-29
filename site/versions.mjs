// Met dans la page les liens, versions et tailles des derniers fichiers publiés sur GitHub.
// Usage : node site/versions.mjs [dossier]   (GH_TOKEN facultatif)
// Le programme Windows et l'APK peuvent venir de versions différentes : on prend, pour chacun,
// la version publiée la plus récente qui contient le fichier.
import { readFileSync, writeFileSync } from 'node:fs';

const page = (process.argv[2] ?? 'site') + '/index.html';
const depot = process.env.GITHUB_REPOSITORY ?? 'UMUTUM-LAB/NGUBA';
const noms = {
  pc: /^Nguba-Setup-(\d+\.\d+\.\d+)\.exe$/,
  arm64: /^Nguba-(\d+\.\d+\.\d+)-arm64\.apk$/,
  armv7: /^Nguba-(\d+\.\d+\.\d+)-armv7\.apk$/,
};

const entetes = { Accept: 'application/vnd.github+json' };
if (process.env.GH_TOKEN) entetes.Authorization = `Bearer ${process.env.GH_TOKEN}`;
const rep = await fetch(`https://api.github.com/repos/${depot}/releases?per_page=50`, { headers: entetes });
if (!rep.ok) throw new Error(`GitHub a répondu ${rep.status}`);
const versions = (await rep.json())
  .filter(v => !v.draft && !v.prerelease)
  .sort((a, b) => b.published_at.localeCompare(a.published_at));

let html = readFileSync(page, 'utf8');
const remplace = (motif, valeur, quoi) => {
  if (!html.match(motif)) throw new Error(`Introuvable dans la page : ${quoi}`);
  html = html.replace(motif, (_, debut, fin) => debut + valeur + fin);
};
for (const [cle, nom] of Object.entries(noms)) {
  const f = versions.flatMap(v => v.assets).find(a => nom.test(a.name) && a.state === 'uploaded');
  if (!f) throw new Error(`Aucun fichier publié pour ${cle}`);
  const version = f.name.match(nom)[1];
  remplace(new RegExp(`(data-lien="${cle}" href=")[^"]*(")`, 'g'), f.browser_download_url, `lien ${cle}`);
  if (cle !== 'armv7') {
    remplace(new RegExp(`(data-version="${cle}">)[^<]*(<)`, 'g'), version, `version ${cle}`);
    remplace(new RegExp(`(data-taille="${cle}">)[^<]*(<)`, 'g'), Math.round(f.size / 1e6), `taille ${cle}`);
  }
  console.log(cle, version, f.browser_download_url);
}
writeFileSync(page, html);
