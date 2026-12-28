import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createTestHarness } from 'wrangler';

const CODE = 'un-code-de-lecture-assez-long';
const configPath = new URL('../wrangler.jsonc', import.meta.url);
const demarrer = (code) => createTestHarness({ workers: [{ configPath, secrets: { CODE_LECTURE: code } }] });
const serveur = demarrer(CODE);
let mf, env;
before(async () => { await serveur.listen(); mf = serveur.getWorker(); env = await mf.getEnv(); });
after(() => serveur.close());

const id = (n) => n.toString(16).padStart(32, '0');
const rapport = (n, plus = {}) => ({
  format: 1, id: id(n), du: '2026-12-21', au: '2026-12-28', nguba: '1.2.0', windows: '10.0.26100', signatures: 2026122801, protection_active: true,
  alertes: [{ alerte: 'lancement suspect', regles: ['agentic_framework'], gravite: 'haute', programme: 'explorer.exe', dossier: 'Windows', signe: true, suite: 'signalé', nombre: 3 }],
  decisions: [{ decision: 'fichier autorisé', regles: ['R'], sha256: 'a'.repeat(64) }], compteurs: { 'analyses automatiques': 4 }, ...plus,
});
let ip = 0;
const deposer = (corps, adresse = `10.0.0.${++ip}`) => mf.fetch('/', { method: 'POST', headers: { 'CF-Connecting-IP': adresse }, body: typeof corps === 'string' ? corps : JSON.stringify(corps) });
const lire = (code, apres = '', adresse = '10.1.0.1') => mf.fetch('/rapports?apres=' + apres, { headers: { Authorization: 'Bearer ' + code, 'CF-Connecting-IP': adresse } });

test('dépôt, renvoi et lecture', async () => {
  assert.equal((await deposer(rapport(1))).status, 201);
  assert.equal((await deposer(rapport(1))).status, 200);
  const { rapports, suite } = await (await lire(CODE)).json();
  assert.equal(suite, null);
  assert.equal(rapports.length, 1);
  const { recu, ...reste } = rapports[0];
  assert.match(recu, /^\d{4}-\d{2}-\d{2}$/);
  assert.deepEqual(reste, rapport(1));
});

test('tout ce qui n\'est pas un rapport est refusé', async () => {
  for (const mauvais of ['', '{', 'null', '[]', {}, rapport(9, { ordinateur: 'PC-PAUL' }), rapport(9, { format: 2 }), rapport(9, { id: 'x' }), rapport(9, { alertes: [{ alerte: 'x', nombre: 1, chemin: 'C:\\' }] }),
    rapport(9, { alertes: [{ alerte: 'x'.repeat(61), nombre: 1 }] }), rapport(9, { compteurs: { a: 'b' } }), rapport(9, { decisions: null }), '{"__proto__":1}']) {
    assert.equal((await deposer(mauvais)).status, 400, JSON.stringify(mauvais));
  }
  assert.equal((await deposer('"' + 'x'.repeat(200_000) + '"')).status, 413);
});

test('lecture impossible sans le code', async () => {
  for (const c of ['', 'faux', CODE + 'x']) assert.equal((await lire(c)).status, 401);
  const codes = [];
  for (let i = 0; i < 12; i++) codes.push((await lire('faux', '', '10.2.0.1')).status);
  assert.equal(codes.at(-1), 429);
  // Un code vide ou trop court n'ouvre jamais la lecture.
  const autre = demarrer('court');
  await autre.listen();
  assert.equal((await autre.fetch('/rapports', { headers: { Authorization: 'Bearer court' } })).status, 503);
  await autre.close();
});

test('un même expéditeur est limité', async () => {
  const codes = [];
  for (let i = 0; i < 12; i++) codes.push((await deposer('{', '10.3.0.1')).status);
  assert.equal(codes.at(-1), 429);
});

test('lecture page par page', async () => {
  for (let i = 100; i < 230; i++) assert.equal((await deposer(rapport(i), `10.4.0.${i}`)).status, 201);
  const vus = [];
  for (let apres = ''; apres !== null;) { const j = await (await lire(CODE, apres)).json(); vus.push(...j.rapports.map((r) => r.id)); apres = j.suite; }
  assert.equal(new Set(vus).size, vus.length);
  assert.equal(vus.length, 131);
});

test('les rapports de plus de 12 mois sont effacés', async () => {
  const db = env.DB;
  await db.prepare("UPDATE rapports SET recu = date('now', '-13 months') WHERE id = ?").bind(id(1)).run();
  await mf.scheduled({ cron: '17 3 * * *' });
  assert.equal((await db.prepare('SELECT COUNT(*) n FROM rapports').first()).n, 130);
});

test('limite par jour', async () => {
  const db = env.DB;
  await db.prepare('UPDATE jours SET nombre = 5000').run();
  assert.equal((await deposer(rapport(999))).status, 429);
});

test('le rapport de Nguba est accepté', async () => {
  // Écrit par `cargo test -p nguba-activity` : les deux côtés suivent le même format.
  const { readFile } = await import('node:fs/promises');
  const { valide } = await import('../src/rapport.js');
  assert.ok(valide(JSON.parse(await readFile(new URL('./rapport-exemple.json', import.meta.url), 'utf8'))));
});
