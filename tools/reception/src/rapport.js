// Contrôle d'un rapport reçu. N'importe qui peut écrire à cette adresse : tout
// ce qui ne ressemble pas exactement à un rapport de Nguba est refusé.
// Les champs sont décrits dans crates/nguba-activity/src/report.rs.

const texte = (max) => (v) => typeof v === 'string' && v.length <= max;
const nombre = (v) => Number.isSafeInteger(v) && v >= 0;
const booleen = (v) => typeof v === 'boolean';
const jour = (v) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v);
const empreinte = (v) => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const liste = (max, test) => (v) => Array.isArray(v) && v.length <= max && v.every(test);
const objet = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Objet dont tous les champs sont connus et corrects ; `requis` doivent y être. */
const forme = (champs, requis) => (v) =>
  objet(v) && Object.keys(v).every((k) => Object.hasOwn(champs, k) && champs[k](v[k])) && requis.every((k) => Object.hasOwn(v, k));

const regles = liste(20, texte(100));
const alerte = forme({
  alerte: texte(60), regles, gravite: texte(100), score: nombre, programme: texte(100), lance_par: texte(100),
  dossier: texte(60), signe: booleen, sha256: empreinte, suite: texte(60), nombre,
}, ['alerte', 'nombre']);
const decision = forme({ decision: texte(60), regles, programme: texte(100), signe: booleen, sha256: empreinte }, ['decision', 'regles']);
const compteurs = (v) => objet(v) && Object.keys(v).length <= 40 && Object.entries(v).every(([k, n]) => k.length <= 60 && nombre(n));

const champs = {
  format: (v) => v === 1,
  id: (v) => typeof v === 'string' && /^[0-9a-f]{32}$/.test(v),
  du: jour, au: jour, nguba: texte(40), windows: texte(40), signatures: nombre, protection_active: booleen,
  alertes: liste(200, alerte), decisions: liste(200, decision), compteurs,
};

export const valide = forme(champs, Object.keys(champs));
