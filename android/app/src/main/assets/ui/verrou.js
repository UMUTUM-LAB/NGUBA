'use strict';
/* Verrou de Nguba : écran d'ouverture et réglages. Ce qui est permis est décidé par Verrou.kt, pas ici. */

/** L'écran de Nguba revient après une absence : cache tout de suite la page. */
nguba.verrouiller = () => {
  if (!etat) return;
  etat.verrou.ferme = true;
  dejaPropose = false;
  $('onglets').hidden = true;
  remplacer($('contenu'));
  dessiner(true);
};
/** Vrai si l'écran de verrouillage peut être redessiné sans effacer un code en cours de frappe ni le suivi d'un SOS. */
const verrouLibre = () => !document.querySelector('.suivi') && Array.from(document.querySelectorAll('.verrou input')).every(c => !c.value);
/** L'empreinte est demandée d'elle-même une fois par ouverture. */
let dejaPropose = false;

const champCode = nom => {
  const c = champSecret(nom);
  if (etat.verrou.actif && etat.verrou.chiffres) c.setAttribute('inputmode', 'numeric');
  return c;
};

VUES.verrou = async () => {
  const v = etat.verrou;
  const code = champCode(v.chiffres ? 'Code de Nguba' : 'Mot de passe de Nguba');
  const refus = h('p', { class: 'refus', role: 'alert' });
  const empreinte = () => appel('verrouEmpreinte').catch(echec);
  const ouvrir = h('button', { class: 'btn fort' }, 'Ouvrir');
  /** Compte à rebours après trop d'erreurs. */
  const attendre = fin => {
    // La page a été redessinée depuis : une autre s'en occupe.
    if (fin.vu && !ouvrir.isConnected) return;
    fin.vu = true;
    const s = Math.ceil((fin.date - Date.now()) / 1000);
    code.disabled = ouvrir.disabled = s > 0;
    ecrire(refus, s > 0 ? `Trop d'essais. Attendez ${s} s.` : '');
    if (s > 0) setTimeout(attendre, 500, fin);
  };
  const essayer = async () => {
    if (ouvrir.disabled || !code.value) return;
    ouvrir.disabled = true;
    ecrire(ouvrir, 'Ouverture');
    try {
      await appel('verrouOuvrir', { code: code.value });
      await rafraichir();
      if (!etat.visite) aller('visite');
    } catch (e) {
      code.value = '';
      ecrire(ouvrir, 'Ouvrir');
      ouvrir.disabled = false;
      ecrire(refus, e.message);
      const n = await appel('etat');
      if (n.verrou.attente > 0) attendre({ date: Date.now() + n.verrou.attente });
      else code.focus();
    }
  };
  ouvrir.addEventListener('click', essayer);
  code.addEventListener('keydown', e => { if (e.key === 'Enter') essayer(); });
  if (v.attente > 0) attendre({ date: Date.now() + v.attente });
  if (v.empreinte === 'active' && !dejaPropose) { dejaPropose = true; empreinte(); }
  const sos = confirmer('SOS', 'Envoyer le SOS ?', async () => { await appel('sosLancer'); suivreSos(sos); }, 'SOS lancé', 'danger');
  return [
    h('div', { class: 'tete' }, h('div', { class: 'marque' }, h('img', { src: 'logo.svg', alt: '' }), 'NGUBA')),
    h('section', { class: 'carte verrou' }, h('span', { class: 'vignette' }, icone('cadenas')), h('h1', {}, 'Nguba est verrouillée'),
      h('p', { class: 'muet' }, etat.gardeActive ? 'La surveillance de votre téléphone continue.' : 'Entrez votre code pour continuer.'),
      h('div', { class: 'champs' }, code, ouvrir, v.empreinte === 'active' && h('button', { class: 'btn', clic: empreinte }, 'Utiliser l\'empreinte')), refus),
    v.oubli > 0
      ? h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Code oublié'),
        h('p', {}, v.oubliPret ? 'Vous pouvez enlever le verrou. Android peut vous demander le code du téléphone.' : `Le verrou pourra être enlevé ${bientot(v.oubli)}. Ouvrir Nguba avec le code ou l'empreinte annule la demande.`),
        v.oubliPret && h('button', { class: 'btn', clic: () => appel('verrouOublie').catch(echec) }, 'Enlever le verrou'))
      : repliable('Code oublié ?', ...para('Vous pourrez enlever le verrou dans 24 heures. Android peut vous demander le code du téléphone, maintenant et à ce moment-là. Ce délai laisse le temps de réagir si la demande ne vient pas de vous.', 'Votre coffre et vos mots de passe gardent leur propre mot de passe.'),
        h('button', { class: 'btn', clic: () => appel('verrouOublie').catch(echec) }, 'J\'ai oublié mon code')),
    h('h2', {}, 'Sans le code'),
    etat.urgence > 0
      ? h('section', { class: 'carte avis danger' }, h('h2', {}, icone('alerte'), 'Internet est coupé par Nguba'), h('p', {}, 'Ouvrez Nguba pour suivre les étapes ou rétablir Internet.'))
      : confirmer('Urgence', 'Couper Internet et tout analyser ?', () => appel('urgenceCommencer'), 'Urgence lancée', 'danger'),
    etat.sosPret && sos,
  ];
};

const bientot = ms => {
  const d = new Date(ms), heure = d.toLocaleTimeString(lieu(), { hour: '2-digit', minute: '2-digit' });
  return d.toDateString() === new Date().toDateString() ? `aujourd'hui à ${heure}` : `demain à ${heure}`;
};

/** Où en est le SOS, sans montrer les proches choisis. */
async function suivreSos(place) {
  const etatSos = h('section', { class: 'carte avis danger suivi', role: 'status' });
  if (place.parentNode) place.parentNode.replaceChild(etatSos, place);
  const suivre = async () => {
    const s = await appel('verrouSos');
    remplacer(etatSos, h('h2', {}, icone('message'), s.reste > 0 ? `Envoi dans ${Math.ceil(s.reste / 1000)} s` : s.envoi ? 'Envoi en cours' : `${pluriel(s.partis, 'SMS parti', 'SMS partis')}`),
      ...(s.reste > 0 ? [h('button', { class: 'btn', clic: async () => { await appel('sosAnnuler').catch(echec); bulle('SOS annulé'); await dessiner(); } }, 'Annuler')] : []));
    if (etatSos.isConnected && (s.reste || s.envoi)) setTimeout(() => suivre().catch(echec), 500);
  };
  await suivre();
}

/* ---------- réglages ---------- */
/** Deux champs identiques, pour ne pas se tromper en choisissant un code. */
function nouveauCode() {
  const a = champSecret('Nouveau code ou mot de passe'), b = champSecret('Le même, encore une fois');
  return { champs: [a, b], lire: () => { if (a.value !== b.value) throw new Error('Les deux codes sont différents'); return a.value; } };
}

VUES['verrou-reglages'] = async () => {
  const v = await appel('verrou');
  if (!v.actif) {
    const n = nouveauCode();
    return [
      titre('Verrou de Nguba'),
      h('p', {}, 'Personne ne pourra ouvrir Nguba, voir vos alertes ou changer vos réglages sans ce code.'),
      h('section', { class: 'carte' }, h('div', { class: 'champs' }, ...n.champs,
        patient('Activer le verrou', 'Activation', async () => { await appel('verrouRegler', { nouveau: n.lire() }); etat = await appel('etat'); dessiner(true); return 'Verrou activé'; }, 'fort')),
        h('p', { class: 'muet' }, 'Au moins 6 chiffres ou lettres. Prenez un autre code que celui du téléphone, et notez-le en lieu sûr.')),
      aSavoir(),
    ];
  }
  return [
    titre('Verrou de Nguba'),
    h('section', { class: 'carte' }, h('div', { class: 'cote' }, h('span', { class: 'vignette ok' }, icone('ok')), h('div', {}, h('h2', {}, 'Le verrou est activé'), h('p', { class: 'muet' }, 'Le code est demandé à l\'ouverture de Nguba.')))),
    v.empreinte !== 'absente' && h('section', { class: 'liste' }, bascule(v.empreinte === 'active', 'Ouvrir par empreinte', 'Une empreinte ajoutée ensuite au téléphone annule ce réglage', oui => appel('verrouEmpreinteRegler', { oui }))),
    h('h2', {}, 'Redemander le code'),
    choix([[0, 'Tout de suite'], [60, 'Après 1 minute'], [300, 'Après 5 minutes']], v.delai, async secondes => { await appel('verrouDelai', { secondes }).catch(echec); await dessiner(); }),
    h('p', { class: 'muet' }, 'Temps passé hors de Nguba avant qu\'elle se verrouille.'),
    h('section', { class: 'liste' }, ligne({ icone: 'cle', nom: 'Changer le code', clic: () => aller('verrou-code', 'changer') }), ligne({ icone: 'cadenas', nom: 'Enlever le verrou', clic: () => aller('verrou-code', 'enlever') })),
    aSavoir(),
  ];
};
const aSavoir = () => h('section', { class: 'carte' }, h('h2', {}, 'À savoir'),
  ...['La surveillance, les alertes et le blocage continuent quand Nguba est verrouillée.', '« Urgence » et « SOS » restent accessibles sans le code.', 'Le verrou n\'empêche pas de désinstaller Nguba. Gardez aussi un code sur le téléphone.', 'Le coffre et les mots de passe gardent leur propre mot de passe.'].map(t => h('p', { class: 'muet' }, t)));

VUES['verrou-code'] = async quoi => {
  const ancien = champCode('Code actuel');
  const n = nouveauCode();
  const finir = async (nom, args, message) => { await appel(nom, args); etat = await appel('etat'); nguba.reculer(); return message; };
  return quoi === 'changer'
    ? [titre('Changer le code'), h('section', { class: 'carte' }, h('div', { class: 'champs' }, ancien, ...n.champs, patient('Changer', 'Changement', () => finir('verrouRegler', { ancien: ancien.value, nouveau: n.lire() }, 'Code changé'), 'fort')))]
    : [titre('Enlever le verrou'), h('section', { class: 'carte' }, h('p', {}, 'Nguba s\'ouvrira de nouveau sans code.'), h('div', { class: 'champs' }, ancien, patient('Enlever', 'Vérification', () => finir('verrouEnlever', { code: ancien.value }, 'Verrou enlevé'), 'fort')))];
};
