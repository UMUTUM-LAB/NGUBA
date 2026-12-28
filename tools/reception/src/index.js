// Boîte privée des rapports d'activité de Nguba.
//   POST /          dépôt d'un rapport, sans compte
//   GET  /          page de lecture (demande le code)
//   GET  /rapports  lecture, avec le code : Authorization: Bearer <code>
// L'adresse IP de l'expéditeur sert à limiter les abus ; elle n'est pas gardée.
import { valide } from './rapport.js';
import { page } from './page.js';

const TAILLE_MAX = 128 * 1024;
const PAR_JOUR = 5000;
const PAR_PAGE = 100;
const CODE_MIN = 20;

// `jours` compte les rapports de chaque jour : un inconnu ne peut pas remplir la base.
const TABLES = [
  'CREATE TABLE IF NOT EXISTS rapports (id TEXT PRIMARY KEY, recu TEXT NOT NULL, nguba TEXT NOT NULL, contenu TEXT NOT NULL) WITHOUT ROWID',
  'CREATE INDEX IF NOT EXISTS rapports_recu ON rapports (recu, id)',
  'CREATE TABLE IF NOT EXISTS jours (jour TEXT PRIMARY KEY, nombre INTEGER NOT NULL) WITHOUT ROWID',
];
let tablesPretes = false;
async function preparer(env) {
  if (tablesPretes) return;
  await env.DB.batch(TABLES.map((t) => env.DB.prepare(t)));
  tablesPretes = true;
}

const reponse = (code, message) => Response.json({ message }, { status: code, headers: { 'Cache-Control': 'no-store' } });

/** Corps de la requête, ou null au-delà de la taille permise. */
async function lire(req) {
  const morceaux = [];
  let taille = 0;
  for await (const m of req.body ?? []) {
    taille += m.byteLength;
    if (taille > TAILLE_MAX) return null;
    morceaux.push(m);
  }
  return new Blob(morceaux).text();
}

async function deposer(req, env) {
  const { success } = await env.LIMITE.limit({ key: req.headers.get('CF-Connecting-IP') ?? 'inconnue' });
  if (!success) return reponse(429, 'Trop de rapports : réessayez plus tard.');
  const texte = await lire(req);
  if (texte === null) return reponse(413, 'Rapport trop gros.');
  let rapport;
  try { rapport = JSON.parse(texte); } catch { return reponse(400, 'Rapport illisible.'); }
  if (!valide(rapport)) return reponse(400, 'Ce n\'est pas un rapport de Nguba.');

  await preparer(env);
  // Nguba renvoie le même rapport quand elle n'a pas reçu la réponse.
  if (await env.DB.prepare('SELECT 1 FROM rapports WHERE id = ?').bind(rapport.id).first()) return reponse(200, 'Déjà reçu, merci.');
  const recu = new Date().toISOString();
  const { nombre } = await env.DB.prepare('INSERT INTO jours VALUES (?, 1) ON CONFLICT (jour) DO UPDATE SET nombre = nombre + 1 RETURNING nombre').bind(recu.slice(0, 10)).first();
  if (nombre > PAR_JOUR) return reponse(429, 'Boîte pleine pour aujourd\'hui.');
  // Seul le jour est gardé, pas l'heure.
  await env.DB.prepare('INSERT OR IGNORE INTO rapports VALUES (?, ?, ?, ?)').bind(rapport.id, recu.slice(0, 10), rapport.nguba, JSON.stringify(rapport)).run();
  return reponse(201, 'Reçu, merci.');
}

/** Comparaison en temps constant. */
async function bonCode(req, env) {
  const attendu = env.CODE_LECTURE ?? '';
  if (attendu.length < CODE_MIN) return false;
  const recu = (req.headers.get('Authorization') ?? '').replace(/^Bearer /, '');
  const [a, b] = await Promise.all([attendu, recu].map((t) => crypto.subtle.digest('SHA-256', new TextEncoder().encode(t))));
  const [x, y] = [new Uint8Array(a), new Uint8Array(b)];
  return x.reduce((d, v, i) => d | (v ^ y[i]), 0) === 0;
}

async function consulter(req, env, url) {
  if ((env.CODE_LECTURE ?? '').length < CODE_MIN) return reponse(503, `Le code de lecture (CODE_LECTURE) doit avoir au moins ${CODE_MIN} caractères : changez-le dans Cloudflare.`);
  if (!await bonCode(req, env)) {
    const { success } = await env.LIMITE.limit({ key: `lecture ${req.headers.get('CF-Connecting-IP')}` });
    return success ? reponse(401, 'Code incorrect.') : reponse(429, 'Trop d\'essais : attendez une minute.');
  }
  await preparer(env);
  // Suite de la page précédente : dernier jour et dernier identifiant lus.
  const [jour = '', id = ''] = (url.searchParams.get('apres') ?? '').split('_');
  const { results } = await env.DB.prepare('SELECT id, recu, contenu FROM rapports WHERE (recu, id) > (?, ?) ORDER BY recu, id LIMIT ?').bind(jour, id, PAR_PAGE).all();
  const fin = results.at(-1);
  const suite = results.length === PAR_PAGE ? `${fin.recu}_${fin.id}` : null;
  // Textes assemblés sans être relus : l'offre gratuite compte le temps de calcul.
  const rapports = results.map((r) => `{"recu":"${r.recu}",${r.contenu.slice(1)}`).join(',');
  return new Response(`{"rapports":[${rapports}],"suite":${JSON.stringify(suite)}}`, { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === '/' && req.method === 'POST') return deposer(req, env);
    if (url.pathname === '/' && req.method === 'GET') return page();
    if (url.pathname === '/rapports' && req.method === 'GET') return consulter(req, env, url);
    return reponse(404, 'Rien ici.');
  },

  /** Chaque nuit : les rapports sont gardés 12 mois. */
  async scheduled(_, env) {
    await preparer(env);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM rapports WHERE recu < date('now', '-12 months')"),
      env.DB.prepare("DELETE FROM jours WHERE jour < date('now', '-12 months')"),
    ]);
  },
};
