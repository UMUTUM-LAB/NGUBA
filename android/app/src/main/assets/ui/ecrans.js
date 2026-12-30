'use strict';
/* Les quatre onglets, l'urgence, les applications et les réglages.

   Chaque onglet répond à une question : est-ce que tout va bien (Accueil), puis-je ouvrir ceci (Vérifier),
   qu'est-ce qui veille sur moi (Protection), où sont mes secrets (Coffre). « Urgence » est en haut des quatre. */

/* ---------- morceaux communs ---------- */
const boutonReglages = () => h('button', { class: 'rond', 'aria-label': 'Réglages', clic: () => aller('reglages') }, icone('reglages'));
const boutonUrgence = () => h('button', { class: 'pilule', clic: () => aller('urgence') }, icone('alerte'), h('span', {}, 'Urgence'));
/** En-tête d'un onglet. L'accueil garde son h1 pour l'état du téléphone. */
const teteOnglet = nom => h('div', { class: 'tete onglet' }, h('h1', {}, nom), boutonUrgence(), boutonReglages());
const teteAccueil = () => h('div', { class: 'tete onglet' }, h('div', { class: 'marque' }, h('img', { src: 'logo.svg', alt: '' }), 'Nguba'), boutonUrgence(), boutonReglages());
const partie = (nom, ...suite) => h('section', { class: 'partie' }, h('h2', {}, nom), ...suite);
const liste = (...l) => h('section', { class: 'liste' }, ...l);
const agir = (nom, args) => () => appel(nom, args).catch(echec);

/** Interrupteur d'un réglage de Nguba. */
const inter = (cle, nom, detail) => h('button', { class: 'ligne', role: 'switch', 'aria-checked': String(!!etat.reglages[cle]), clic: async () => {
  await appel('regler', { cle, valeur: !etat.reglages[cle] }).catch(echec);
  setTimeout(() => rafraichir().catch(echec), 800);
  await rafraichir();
} }, h('span', { class: 'texte' }, h('div', { class: 'nom' }, nom), detail && h('div', { class: 'muet' }, detail)), h('span', { class: 'inter' }));

/* ---------- le bouclier ---------- */
/** Appels et SMS, vol et perte : leur état dépend d'Android et du module SMS. */
let dehors = { tel: false, vol: false, telPret: false, volPret: false };
const lireDehors = async () => { dehors = await appel('protections'); };
const allumees = () => ({ apps: etat.gardeActive && etat.reglages.garde, net: etat.reseauActif, tel: dehors.tel, vie: etat.gardeActive && etat.reglages.comportements, vol: dehors.vol });
const PARTIES = { net: 'M48 9.7 L17 21 V46 H48 Z', tel: 'M52 9.7 L83 21 V46 H52 Z', vie: 'M17 50 C18 70 31 84 48 91.2 V50 Z', vol: 'M83 50 C82 70 69 84 52 91.2 V50 Z' };
/** Cinq parties, une par protection ; le centre dit si une menace est présente. */
function bouclier(danger) {
  const on = allumees();
  const b = h('span', { class: 'bouclier', 'aria-hidden': 'true' });
  // Dessin fixe, sans aucune donnée extérieure.
  b.innerHTML = `<svg viewBox="12 5 76 91">${Object.keys(PARTIES).map(k => `<path class="part${on[k] ? ' on' : ''}" d="${PARTIES[k]}"/>`).join('')}
    <path class="centre${danger ? ' mal' : on.apps ? ' on' : ''}" d="M50 28 L67 34.5 V50 C67 62 60 69 50 73.5 C40 69 33 62 33 50 V34.5 Z"/><path class="signe" d="${danger ? 'M50 41 V52 M50 60 V60.5' : on.apps ? 'M42 50 L48 56 L59 43' : 'M42 51 H58'}"/></svg>`;
  return b;
}
const enMarche = () => { const on = allumees(); return Object.keys(on).filter(k => on[k]).length; };
const phraseBouclier = () => { const n = enMarche(); return n === 5 ? 'Tout est en marche' : n === 0 ? 'Aucune protection en marche' : `${n > 1 ? n + ' protections' : '1 protection'} sur 5`; };

/* ---------- accueil ---------- */
const jugee = x => RANG[x.level] > 1 && !x.confiance;
/** Applications et fichiers à traiter, du plus grave au moins grave. */
let menaces = [];
async function lireMenaces() {
  menaces = [];
  if (!etat.alertes) return;
  for (const x of await appel('applications')) if (jugee(x)) menaces.push({ rang: RANG[x.level] * 1000 + x.score, sur: x.level === 'malveillant', nom: x.label, detail: raisonCourte(x), clic: () => aller('application', x.package) });
  if (etat.alertesFichiers) for (const f of await appel('fichiers')) menaces.push({ rang: RANG[f.level] * 1000, sur: f.level === 'malveillant', fichier: true, nom: f.name, detail: f.title + '.', clic: () => aller('fichiers') });
  menaces.sort((a, b) => b.rang - a.rang);
}
const espionne = x => x.threats.some(t => t.kind === 'espion') || x.reasons.some(r => /logiciel espion |peut suivre ce téléphone/.test(r.text));
const essaiSeul = x => x.threats.length > 0 && x.threats.every(t => t.kind === 'test');
const raisonCourte = x => essaiSeul(x) ? 'C\'est un fichier de test antivirus, sans danger.'
  : x.level !== 'malveillant' ? 'Plusieurs indices inquiétants. L\'avez-vous installée vous-même ?'
  : espionne(x) ? 'C\'est un logiciel espion connu.' : 'Elle correspond à une menace connue.';

/** Le bilan du téléphone coûte cher et ne change pas d'une seconde à l'autre. */
let bilanLu = null;
async function bilanRecent() {
  if (!bilanLu || Date.now() - bilanLu.date > 60e3) bilanLu = { date: Date.now(), bilan: await appel('bilan') };
  return bilanLu.bilan;
}
document.addEventListener('visibilitychange', () => { bilanLu = null; });
const corriger = id => () => guideDe(id) ? aller('guide', id) : appel('ouvrirReglage', { id }).catch(echec);
const mauvais = b => b.checks.filter(c => c.state === 'attention' || c.state === 'danger');

/** Ce que la personne peut améliorer, le plus utile en tête. */
let conseils = [];
async function lireConseils() {
  const r = etat.reglages, a = etat.autorisations;
  conseils = [];
  if (!etat.noyau) return;
  if (!r.garde) conseils.push({ icone: 'bouclier', ton: 'attention', nom: 'Remettre la surveillance en marche', detail: 'Les nouvelles applications ne sont pas vérifiées', clic: () => regler('garde', true) });
  else if (!etat.gardeActive) conseils.push({ icone: 'bouclier', ton: 'attention', nom: 'La surveillance s\'est arrêtée', detail: 'Le téléphone a pu la couper pour sa batterie', clic: () => aller('batterie') });
  if (!a.notifications) conseils.push({ icone: 'cloche', nom: 'Autoriser les notifications', detail: 'Pour vous prévenir d\'un danger', clic: agir('autoriser', { quoi: 'notifications' }) });
  if (!a.fichiers) conseils.push({ icone: 'fichiers', nom: 'Autoriser l\'accès aux fichiers', detail: 'Pour vérifier ce que vous recevez et téléchargez', clic: agir('autoriser', { quoi: 'fichiers' }) });
  if (!r.reseau) conseils.push({ icone: 'reseau', nom: 'Bloquer les faux sites', detail: 'Et les espions connus, dans toutes les applications', clic: () => aller('reseau') });
  for (const c of mauvais(await bilanRecent())) {
    const g = guideDe(c.id);
    conseils.push({ icone: 'telephone', nom: g ? g.nom : c.title, detail: g ? c.title : undefined, clic: corriger(c.id) });
  }
}

const boutonArreter = () => h('button', { class: 'btn', clic: () => { appel('arreter'); bulle('Arrêt de l\'analyse'); } }, 'Arrêter l\'analyse');
/** État du téléphone. Pendant une analyse, cette partie seule est redessinée. */
function heros() {
  const a = etat.avancement, der = etat.derniereAnalyse;
  const sures = menaces.filter(m => m.sur), autres = menaces.length - sures.length;
  const reste = autres ? `${pluriel(autres, 'autre élément', 'autres éléments')} à vérifier.` : 'Rien d\'autre n\'a été trouvé.';
  const tete = menaces[0];
  const [e, t, d] = a.enCours
    ? ['travail', 'Analyse en cours', a.total ? `${a.fait} sur ${a.total} applications. Vous pouvez continuer à utiliser le téléphone.` : a.fait ? `${pluriel(a.fait, 'fichier vérifié', 'fichiers vérifiés')}. Vous pouvez continuer à utiliser le téléphone.` : a.etape]
    : etat.noyau === null ? ['travail', 'Préparation de Nguba', 'Chargement des listes de menaces. Cela prend plus de temps la première fois.']
    : sures.length ? ['danger', sures.length > 1 ? `${sures.length} éléments à retirer` : tete.fichier ? 'Un fichier à retirer' : 'Une application à retirer', reste]
    : menaces.length ? ['attention', menaces.length > 1 ? `${menaces.length} éléments à vérifier` : tete.fichier ? 'Un fichier à vérifier' : 'Une application à vérifier', 'Aucune menace connue, mais Nguba préfère vous demander.']
    : !der ? ['attention', 'Première analyse à faire', 'Lancez-la maintenant pour vérifier toutes vos applications.']
    : conseils.length ? ['ok', 'Aucune menace trouvée', `Vérifié ${quand(der.date)}. ${pluriel(conseils.length, 'réglage à améliorer', 'réglages à améliorer')}.`]
    : ['ok', 'Tout va bien', `Vérifié ${quand(der.date)}. Nguba continue de veiller.`];
  const barre = a.enCours && h('div', { class: 'jauge avance' + (a.total ? '' : ' floue') }, h('i', {}));
  if (barre && a.total) barre.firstChild.style.width = Math.max(3, a.fait * 100 / a.total) + '%';
  return h('section', { class: 'heros', id: 'heros', 'data-etat': e },
    h('div', { class: 'haut' }, h('div', { class: 'phrase' }, h('h1', {}, t), h('p', { class: 'muet' }, d)),
      h('button', { 'aria-label': `Mes protections : ${dire(phraseBouclier())}`, clic: () => aller('protection') }, bouclier(e === 'danger'))),
    barre);
}

/** La menace la plus grave, avec un seul bouton ; les autres en dessous. */
function carteMenaces() {
  if (!menaces.length || etat.avancement.enCours) return null;
  const m = menaces[0];
  return [
    h('section', { class: 'carte avis' + (m.sur ? ' danger' : '') }, h('h2', { class: 'grandnom' }, brut(m.nom)), h('p', {}, m.detail), h('button', { class: 'btn fort', clic: m.clic }, 'Voir quoi faire')),
    menaces.length > 1 && liste(menaces.slice(1, 3).map(x => ligne({ icone: x.fichier ? 'fichiers' : 'applications', ton: x.sur ? 'danger' : 'attention', nom: brut(x.nom), detail: x.detail, clic: x.clic })),
      menaces.length > 3 && ligne({ icone: 'applications', nom: 'Tout voir', clic: () => aller('applications') })),
  ];
}
const carteUrgence = () => etat.urgence > 0 && h('section', { class: 'carte avis danger' }, h('h2', {}, icone('alerte'), 'Internet est coupé par Nguba'), h('p', {}, 'Suivez les étapes, puis rétablissez Internet.'), h('button', { class: 'btn fort', clic: () => aller('urgence') }, 'Voir les étapes'));

/** Raccourcis de l'accueil. Les quatre premiers sont là d'office, les autres s'ajoutent dans « Personnaliser l'accueil ». */
const DOFFICE = ['message', 'qr', 'fichier', 'ecoute'];
const tuiles = () => [
  { id: 'message', icone: 'message', nom: 'Vérifier un message', attend: true, clic: () => aller('message') },
  { id: 'qr', icone: 'qr', nom: 'Vérifier un QR code', clic: () => aller('qr') },
  { id: 'fichier', icone: 'fichiers', nom: 'Vérifier un fichier', attend: true, clic: agir('choisirFichier') },
  { id: 'ecoute', icone: 'oreille', nom: 'Suis-je sur écoute ?', attend: true, clic: () => aller('ecoute') },
  { id: 'mots', icone: 'cle', nom: 'Mots de passe', clic: () => aller('mots') },
  { id: 'coffre', icone: 'coffre', nom: 'Photos et documents', clic: () => aller('coffre') },
  { id: 'sos', icone: 'message', nom: 'SOS', clic: () => aller('sos') },
  { id: 'alarme', icone: 'cloche', nom: 'Alarme antivol', clic: () => aller('alarme') },
  { id: 'applications', icone: 'applications', nom: 'Mes applications', clic: () => aller('applications') },
  { id: 'comptes', icone: 'oeil', nom: 'Mes comptes', clic: () => aller('comptes') },
  { id: 'appels', icone: 'appel', nom: 'Filtrer les appels', clic: () => aller('appels') },
  { id: 'reseau', icone: 'reseau', nom: 'Internet', clic: () => aller('reseau') },
  { id: 'maximale', icone: 'bouclier', nom: 'Sécurité maximale', clic: () => aller('maximale') },
  { id: 'quarantaine', icone: 'coffre', nom: 'Quarantaine', clic: () => aller('quarantaine') },
  { id: 'journal', icone: 'horloge', nom: 'Journal', clic: () => aller('journal') },
  { id: 'aide', icone: 'aide', nom: 'Aide', clic: () => aller('aide') },
];
function tuilesRangees() {
  const ordre = etat.accueil.ordre || [];
  const rang = t => { const i = ordre.indexOf(t.id); return i < 0 ? 99 : i; };
  return tuiles().map((t, i) => [rang(t), i, t]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(x => x[2]);
}
/** `caches` vient des versions 1.x, où tout était montré sauf ce qu'on cachait : un ajout y est noté « +id ». */
const cachees = () => etat.accueil.caches || [];
const montree = id => DOFFICE.indexOf(id) >= 0 ? cachees().indexOf(id) < 0 : cachees().indexOf('+' + id) >= 0;
const tuile = t => h('button', { class: 'tuile', disabled: t.attend && !etat.noyau, clic: t.clic }, icone(t.icone), h('span', {}, t.nom));

VUES.accueil = async () => {
  await Promise.all([lireDehors(), lireMenaces(), lireConseils()]);
  if (etat.reglages.simple) return accueilSimple();
  const a = etat.avancement, raccourcis = tuilesRangees().filter(t => montree(t.id));
  return [
    teteAccueil(), carteBarrage(), heros(),
    a.enCours ? boutonArreter() : carteMenaces(),
    carteUrgence(),
    !a.enCours && !menaces.length && h('button', { class: 'btn fort', disabled: !etat.noyau, clic: () => analyser(false) }, icone('loupe'), h('span', {}, 'Analyser maintenant')),
    carteVersion(),
    // Une menace passe avant les conseils.
    !a.enCours && !menaces.length && conseils.length > 0 && h('section', { class: 'partie' }, h('div', { class: 'cote' }, h('h2', {}, 'À faire quand vous avez le temps'),
      conseils.length > 2 && h('button', { class: 'voir', 'aria-label': 'Tout voir : à faire', clic: () => aller('afaire') }, 'Tout voir')), liste(conseils.slice(0, 2).map(ligne))),
    raccourcis.length > 0 && partie('Un doute ?', h('div', { class: 'tuiles' }, raccourcis.map(tuile))),
  ];
};
VUES.afaire = async () => {
  await lireConseils();
  return [titre('À faire'), conseils.length ? [h('p', { class: 'muet' }, 'Rien d\'urgent. Chaque ligne corrigée rend le téléphone plus difficile à attaquer.'), liste(conseils.map(ligne))]
    : vide('ok', 'Tout est réglé', 'Rien à faire de votre côté.')];
};

async function analyser(complete) {
  if (complete && !etat.autorisations.fichiers) bulle('Sans l\'accès aux fichiers, seules les applications seront vérifiées');
  await appel('analyser', { complete }).catch(echec);
  etat = await appel('etat');
  // Le suivi de l'analyse est sur l'accueil.
  if (page().vue === 'verifier' || page().vue === 'applications') aller('accueil'); else await redessiner();
}

/* ---------- vérifier ---------- */
VUES.verifier = async () => {
  const der = etat.derniereAnalyse, apps = alertesDe('applications'), fichiers = alertesDe('fichiers');
  const points = etat.noyau ? mauvais(await bilanRecent()).length : 0;
  return [
    teteOnglet('Vérifier'),
    partie('Avant d\'ouvrir', liste(
      ligne({ icone: 'message', nom: 'Un message ou un lien', detail: 'SMS, WhatsApp, e-mail', clic: () => aller('message') }),
      ligne({ icone: 'qr', nom: 'Un QR code', detail: 'Voir où il mène avant de l\'ouvrir', clic: () => aller('qr') }),
      ligne({ icone: 'fichiers', nom: 'Un fichier ou une application', detail: 'Pièce jointe, document, APK', clic: agir('choisirFichier') }))),
    partie('Mon téléphone',
      etat.avancement.enCours ? h('button', { class: 'btn', clic: () => aller('accueil') }, 'Analyse en cours : voir')
        : h('div', { class: 'boutons' }, h('button', { class: 'btn fort', disabled: !etat.noyau, clic: () => analyser(false) }, 'Analyse rapide'), h('button', { class: 'btn', disabled: !etat.noyau, clic: () => analyser(true) }, 'Tout analyser')),
      liste(
        ligne({ icone: 'applications', nom: 'Mes applications', detail: der ? pluriel(der.applications, 'application analysée', 'applications analysées') : 'Pas encore analysées', puce: apps > 0 ? `${apps} à voir` : undefined, tonPuce: 'attention', clic: () => aller('applications') }),
        ligne({ icone: 'telephone', nom: 'Réglages du téléphone', detail: points ? pluriel(points, 'point à corriger', 'points à corriger') : 'Mises à jour, écran verrouillé, réglages dangereux', clic: () => aller('telephone') }),
        ligne({ icone: 'oreille', nom: 'Suis-je sur écoute ?', detail: 'Micro, applications, renvois d\'appel', clic: () => aller('ecoute') }))),
    partie('Résultats', liste(
      ligne({ icone: 'horloge', nom: 'Dernière analyse', detail: der ? quand(der.date) : 'Aucune pour le moment', clic: () => aller('analyse') }),
      ligne({ icone: 'fichiers', nom: 'Fichiers signalés', detail: fichiers ? undefined : 'Aucun', puce: fichiers > 0 ? `${fichiers} à voir` : undefined, tonPuce: 'attention', clic: () => aller('fichiers') }),
      ligne({ icone: 'coffre', nom: 'Quarantaine', detail: 'Fichiers dangereux mis de côté', clic: () => aller('quarantaine') }))),
  ];
};

/* ---------- protection ---------- */
/** Ligne qui ouvre une page et porte aussi un interrupteur. */
const protege = (icon, nom, detail, vue, oui, basculer) => h('div', { class: 'ligne double' },
  h('button', { class: 'ouvrir', clic: () => aller(vue) }, h('span', { class: 'pic' }, icone(icon)), h('span', { class: 'texte' }, h('div', { class: 'nom' }, nom), h('div', { class: 'muet' }, detail))),
  h('button', { class: 'commande', role: 'switch', 'aria-label': nom, 'aria-checked': String(!!oui), clic: () => basculer(!oui) }, h('span', { class: 'inter' })));
/** Appels et SMS, vol et perte : la première fois, il manque un réglage que seule la personne peut faire. */
const basculerDehors = (quoi, vue) => async oui => {
  await appel('proteger', { quoi, oui }).catch(echec);
  await lireDehors();
  if (oui && !dehors[quoi]) { aller(vue); bulle('Il reste un réglage à faire ici'); } else await rafraichir();
};
const plusTard = () => setTimeout(() => rafraichir().catch(echec), 900);
VUES.protection = async () => {
  await lireDehors();
  const on = allumees(), r = etat.reglages;
  return [
    teteOnglet('Protection'),
    h('section', { class: 'resume' }, bouclier(false), h('div', {}, h('h2', {}, phraseBouclier()), h('p', { class: 'muet' }, 'Chaque partie du bouclier est une protection.'))),
    liste(
      protege('applications', 'Applications et fichiers', 'Vérifiés dès leur arrivée', 'protection-apps', on.apps, async oui => {
        if (!oui && (on.net || on.vie)) bulle('Internet et Vie privée s\'arrêtent aussi : ils dépendent de cette surveillance');
        await regler('garde', oui); plusTard();
      }),
      protege('reseau', 'Internet', 'Faux sites, espions, publicités', 'reseau', on.net, async oui => { await reglerReseau(oui); }),
      protege('appel', 'Appels et SMS', 'Numéros refusés, SMS suspects', 'protection-tel', on.tel, basculerDehors('tel', 'protection-tel')),
      protege('oeil', 'Vie privée', 'Caméra, micro, codes de banque', 'protection-vie', on.vie, async oui => {
        if (oui && !r.garde) await appel('regler', { cle: 'garde', valeur: true }).catch(echec);
        await regler('comportements', oui); plusTard();
      }),
      protege('cloche', 'Vol et perte', 'Alarme et ordres par SMS secret', 'protection-vol', on.vol, basculerDehors('vol', 'protection-vol'))),
    h('section', { class: 'carte pose' }, h('h2', {}, etat.maximale ? 'Sécurité maximale en marche' : 'Un voyage ou un doute ?'),
      h('p', { class: 'muet' }, etat.maximale ? 'Vos réglages d\'avant reviendront quand vous l\'arrêterez.' : 'Activez tout d\'un coup. Vos réglages reviendront ensuite.'),
      h('button', { class: 'btn', clic: () => aller('maximale') }, etat.maximale ? 'Voir ou arrêter' : 'Sécurité maximale')),
  ];
};
const enPause = quoi => h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'En pause'), h('p', {}, 'Vos listes et vos réglages sont gardés.'),
  h('button', { class: 'btn fort', clic: async () => { await appel('proteger', { quoi, oui: true }).catch(echec); await rafraichir(); } }, 'Reprendre'));

VUES['protection-apps'] = async () => [
  titre('Applications et fichiers'),
  liste(
    inter('garde', 'Surveiller les installations', 'Chaque application est analysée dès son arrivée'),
    inter('telechargements', 'Surveiller les fichiers reçus', 'Téléchargements, WhatsApp, Telegram, Bluetooth, Xender et clés USB lisibles')),
  !etat.autorisations.fichiers && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Accès aux fichiers non accordé'), h('p', {}, 'Sans lui, Nguba vérifie vos applications mais pas vos téléchargements ni vos documents.'),
    h('button', { class: 'btn', clic: agir('autoriser', { quoi: 'fichiers' }) }, 'Autoriser')),
  partie('Voir', liste(
    ligne({ icone: 'applications', nom: 'Mes applications', detail: 'Ce que chacune peut faire', clic: () => aller('applications') }),
    ligne({ icone: 'horloge', nom: 'Installées et supprimées', detail: 'Ce qui a changé dans le téléphone', clic: () => aller('historique') }),
    ligne({ icone: 'coffre', nom: 'Quarantaine', detail: 'Fichiers dangereux mis de côté', clic: () => aller('quarantaine') }))),
];
VUES['protection-tel'] = async () => {
  const [a, s] = await Promise.all([appel('appels'), appel('sms')]);
  return [
    titre('Appels et SMS'),
    a.pause && enPause('tel'),
    liste(
      ligne({ icone: 'appel', nom: 'Filtrer les appels', detail: !a.possible ? 'Il faut Android 10' : a.actif ? 'Vos contacts passent toujours' : 'Refuser les numéros indésirables', puce: a.actif ? 'En marche' : a.possible ? 'À activer' : undefined, tonPuce: a.actif ? 'ok' : 'attention', clic: () => aller('appels') }),
      ligne({ icone: 'message', nom: 'SMS suspects', detail: 'Une alerte quand une arnaque arrive', puce: s.recevoir ? s.alertes ? 'En marche' : 'Arrêtés' : 'À activer', tonPuce: s.recevoir && s.alertes ? 'ok' : 'attention', clic: () => aller('sms') })),
    h('p', { class: 'muet' }, 'Nguba ne lit ni vos contacts ni votre journal d\'appels, et ne garde aucun SMS.'),
  ];
};
VUES['protection-vie'] = async () => [
  titre('Vie privée'),
  liste(inter('comportements', 'Surveiller les comportements', 'Caméra, micro, nouveaux droits et envois de données')),
  partie('Voir', liste(
    ligne({ icone: 'camera', nom: 'Caméra, micro et droits', detail: 'Qui s\'en est servi, et quand', clic: () => aller('comportements') }),
    ligne({ icone: 'oeil', nom: 'Mes comptes', detail: 'Qui peut lire vos codes, vos SMS ou votre écran', clic: () => aller('comptes') }))),
];
VUES['protection-vol'] = async () => {
  const s = await appel('sms');
  return [
    titre('Vol et perte'),
    s.pauseVol && enPause('vol'),
    liste(
      ligne({ icone: 'cloche', nom: 'Alarme antivol', detail: 'Sonne si on prend votre téléphone posé', puce: etat.alarme ? 'En marche' : undefined, tonPuce: 'ok', clic: () => aller('alarme') }),
      ligne({ icone: 'message', nom: 'Ordres par SMS secret', detail: 'Le faire sonner ou le retrouver depuis un autre téléphone', puce: s.secret && s.recevoir ? 'Prêt' : 'À préparer', tonPuce: s.secret && s.recevoir ? 'ok' : 'attention', clic: () => aller('perdu') }),
      ligne({ icone: 'reseau', nom: 'Localiser avec Google', detail: 'Passe par Internet et votre compte Google', clic: agir('localiser') })),
    h('p', { class: 'muet' }, 'Gardez aussi un code sur l\'écran du téléphone : c\'est lui qui protège vos données d\'un voleur.'),
  ];
};

/* ---------- SMS suspects, téléphone perdu ---------- */
/** Le module qui a seul le droit de lire les SMS : à installer, à autoriser, à mettre à jour. */
const carteModule = s => !s.installe ? h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Installez le module Nguba SMS'),
  h('p', {}, 'Lire les SMS demande un petit module à part, déjà fourni dans Nguba. Il n\'a pas accès à Internet.'),
  h('p', { class: 'muet' }, 'Android vous demandera d\'autoriser Nguba à installer une application, puis de confirmer. Google peut refuser un module qui lit les SMS : tout le reste de Nguba continue alors de marcher.'),
  patient('Installer Nguba SMS', 'Préparation', () => appel('installerModule'), 'fort'))
  : !s.recevoir ? h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Autorisez Nguba SMS'), h('p', {}, 'Le module est installé, mais il ne peut pas encore recevoir les SMS.'),
    h('p', { class: 'muet' }, 'Android refuse souvent au premier essai, car Nguba ne vient pas du Play Store. Nguba SMS vous montre alors comment débloquer ce droit.'),
    h('button', { class: 'btn fort', clic: agir('ouvrirModule') }, 'Ouvrir Nguba SMS'))
  : !s.aJour && h('section', { class: 'carte' }, h('h2', {}, 'Nouvelle version de Nguba SMS'), patient('Mettre à jour le module', 'Préparation', () => appel('installerModule'), 'fort'));
const droitsModule = s => s.installe && h('button', { class: 'btn', clic: agir('ouvrirModule') }, 'Autorisations de Nguba SMS');

VUES.sms = async () => {
  const s = await appel('sms');
  return [
    titre('SMS suspects'), carteModule(s),
    s.recevoir && s.pauseTel && enPause('tel'),
    s.recevoir && liste(bascule(s.alertes, 'Alerter sur les SMS suspects', 'Chaque SMS est vérifié à son arrivée, sans être gardé ni envoyé', oui => appel('smsAlertes', { oui }))),
    liste(ligne({ icone: 'message', nom: 'Vérifier un message', detail: 'Un SMS déjà reçu, WhatsApp, un e-mail', clic: () => aller('message') })),
    droitsModule(s),
  ];
};
VUES.perdu = async () => {
  const s = await appel('sms');
  const mot = h('input', { type: 'text', placeholder: 'Votre mot secret', 'aria-label': 'Mot secret', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' });
  const garder = async m => { await appel('secret', { mot: m }); return m ? 'Mot secret enregistré' : 'Ordres par SMS désactivés'; };
  const ordre = (nom, detail) => h('div', {}, h('p', { class: 'nom' }, nom), h('p', { class: 'muet' }, detail));
  return [
    titre('Ordres par SMS secret'), carteModule(s),
    s.recevoir && s.pauseVol && enPause('vol'),
    h('section', { class: 'carte' }, h('h2', {}, 'Mot secret'),
      h('p', {}, s.secret ? 'Un mot secret est enregistré. Envoyez-le depuis un autre téléphone, suivi d\'un ordre :' : 'Choisissez un mot que vous seul connaissez, d\'au moins 8 caractères avec des lettres et des chiffres. Envoyé depuis un autre téléphone, il commande celui-ci :'),
      ordre('Mot secret + alarme', 'La sirène sonne au maximum, même en silencieux, jusqu\'au déverrouillage ou 10 minutes.'),
      ordre('Mot secret + position', s.installe && !s.position ? 'Le droit de lire la position manque dans Nguba SMS.' : 'Le téléphone répond par un SMS avec sa position sur une carte. Cinq réponses par heure au plus.'),
      ordre('Mot secret + stop', 'Arrête la sirène.'),
      h('div', { class: 'champs' }, mot, patient(s.secret ? 'Changer le mot secret' : 'Enregistrer', 'Enregistrement', () => garder(mot.value.trim()), 'fort')),
      s.secret && confirmer('Supprimer le mot secret', 'Confirmer', () => garder(''), 'Ordres par SMS désactivés', 'danger')),
    droitsModule(s),
    h('section', { class: 'carte' }, h('h2', {}, 'À savoir'),
      h('p', { class: 'muet' }, 'Toute personne qui connaît le mot secret peut demander votre position : ne le donnez qu\'à un proche de confiance, et changez-le après usage. Le SMS qui le contient reste visible dans vos messages.'),
      h('p', { class: 'muet' }, 'Ces ordres ne marchent plus si le voleur éteint le téléphone, retire la carte SIM, ou si le téléphone a redémarré sans être déverrouillé. Le service de Google passe par Internet : gardez les deux.')),
  ];
};

/* ---------- coffre ---------- */
VUES.secrets = async () => {
  const [m, c] = await Promise.all([appel('mots'), appel('coffre')]);
  const carte = (icon, nom, detail, bouton, clic) => h('section', { class: 'carte' }, h('div', { class: 'cote' }, h('span', { class: 'pic grand' }, icone(icon)), h('div', {}, h('h2', {}, nom), h('p', { class: 'muet' }, detail))),
    h('button', { class: 'btn fort', clic }, bouton));
  const empreinte = m.existe && !m.ouvert && m.empreinte === 'active';
  return [
    teteOnglet('Coffre'),
    h('p', { class: 'muet' }, 'Tout est chiffré et reste dans ce téléphone.'),
    carte('cle', 'Mots de passe', m.ouvert ? 'Ouverts en ce moment' : 'Gardés, créés et remplis pour vous', m.ouvert ? 'Voir mes mots de passe' : empreinte ? 'Ouvrir avec mon empreinte' : m.existe ? 'Ouvrir mes mots de passe' : 'Commencer', () => { aller('mots'); if (empreinte) appel('motsEmpreinte').catch(echec); }),
    carte('coffre', 'Photos et documents', c.ouvert ? 'Ouvert en ce moment' : 'Cachés des autres applications', c.ouvert ? 'Voir mes documents' : c.existe ? 'Ouvrir le coffre' : 'Créer le coffre', () => aller('coffre')),
    liste(
      ligne({ icone: 'ok', nom: 'Tester un mot de passe', detail: 'Est-il assez solide ?', clic: () => aller('tester-mot') }),
      ligne({ icone: 'envoi', nom: 'Sauvegarde', detail: m.sauvegarde ? 'Faite ' + quand(m.sauvegarde) : 'Pour ne rien perdre en changeant de téléphone', clic: () => aller('sauvegarde') })),
  ];
};
VUES['tester-mot'] = async () => {
  const mot = champSecret('Mot de passe à tester'), avis = h('p', { role: 'status' }, 'La réponse s\'affiche pendant que vous tapez.');
  const voir = h('button', { class: 'btn', clic: () => { const c = mot.type === 'password'; mot.type = c ? 'text' : 'password'; ecrire(voir, c ? 'Cacher' : 'Voir'); } }, 'Voir');
  mot.addEventListener('input', () => juger(mot.value, '', avis));
  return [titre('Tester un mot de passe'), h('section', { class: 'carte' }, h('div', { class: 'champs' }, mot, voir), avis),
    h('p', { class: 'muet' }, 'Le test se fait dans le téléphone. Ce que vous tapez n\'est ni gardé, ni envoyé.')];
};

/* ---------- urgence ---------- */
const grosChoix = (icon, nom, detail, clic, ton = '') => h('button', { class: 'choixgros ' + ton, clic }, icone(icon), h('span', {}, h('span', { class: 'nom' }, nom), h('span', { class: 'detail' }, detail)));
VUES.urgence = async quoi => {
  const u = await appel('urgence'), a = etat.avancement;
  if (!u.depuis) return quoi === 'telephone' ? [
    titre('Mon téléphone agit tout seul'),
    h('section', { class: 'carte' }, h('h2', {}, 'Ce bouton va'),
      etapes(['Couper Internet pour toutes les applications, sauf Nguba. Les appels et les SMS marchent toujours.', 'Analyser tout le téléphone.', 'Vous guider pas à pas.']),
      h('button', { class: 'btn fort', disabled: !etat.noyau, clic: agir('urgenceCommencer') }, 'Couper Internet et tout analyser')),
    h('p', { class: 'muet' }, 'Vous pourrez rétablir Internet à tout moment. Android peut vous demander d\'accepter un VPN : il reste dans votre téléphone et sert seulement à la coupure.'),
    h('button', { class: 'btn', clic: agir('ouvrirReglage', { id: 'avion' }) }, 'Mode avion (coupe aussi les appels)'),
  ] : [
    titre('Urgence'),
    h('p', { class: 'question' }, 'Que se passe-t-il ?'),
    grosChoix('message', 'Je suis en danger', etat.sosPret ? 'Prévenir mes proches par SMS, avec ma position' : 'Choisir les proches à prévenir par SMS', () => aller('sos'), 'rouge'),
    grosChoix('alerte', 'Mon téléphone agit tout seul', 'Couper Internet, tout analyser, puis me guider', () => aller('urgence', 'telephone')),
    grosChoix('cle', 'J\'ai donné un code ou de l\'argent', 'Prévenir la banque, puis reprendre mes comptes', () => aller('donne')),
    grosChoix('cloche', 'On me prend mon téléphone', 'Faire sonner la sirène, même en silencieux', () => aller('pris')),
    h('p', { class: 'muet' }, 'En danger immédiat, appelez d\'abord les secours.'),
  ];
  let numero = 0;
  const etape = (id, nom, detail, ...boutons) => {
    const fait = u.etapes.indexOf(id) >= 0;
    return h('section', { class: 'carte' + (fait ? ' faite' : '') },
      h('button', { class: 'cote', role: 'checkbox', 'aria-checked': String(fait), clic: async () => { await appel('urgenceEtape', { id, fait: !fait }).catch(echec); await dessiner(); } }, h('span', { class: 'case' }, icone('ok')), h('h2', {}, `${++numero}. ${nom}`)),
      !fait && h('p', { class: 'muet' }, detail), !fait && boutons);
  };
  const bouton = (nom, clic, ton = '') => h('button', { class: 'btn ' + ton, clic }, nom);
  const composer = code => agir('composer', { code });
  return [
    titre('Urgence'),
    u.coupure ? h('section', { class: 'carte avis danger' }, h('h2', {}, icone('alerte'), 'Internet est coupé'), h('p', {}, `Depuis ${quand(u.depuis).replace(/^il y a /, '')}. Les appels et les SMS marchent toujours.`))
      : h('section', { class: 'carte avis' }, h('h2', {}, icone('alerte'), 'Internet n\'est pas encore coupé'), h('p', {}, 'Si ce message reste, un autre VPN bloque la coupure : utilisez le mode avion.'), bouton('Mode avion', agir('ouvrirReglage', { id: 'avion' }))),
    h('button', { class: 'btn danger', clic: () => aller('sos') }, icone('message'), h('span', {}, etat.sosPret ? 'Prévenir mes proches' : 'Préparer un SOS')),
    etape('banque', 'Prévenez votre banque', 'Si vous avez donné un code ou si de l\'argent est parti, appelez tout de suite votre banque et votre opérateur de mobile money : demandez-leur de bloquer le compte. Prenez leur numéro sur votre carte ou un ancien relevé, jamais dans un message reçu.'),
    etape('analyse', 'Regardez le résultat de l\'analyse', a.enCours ? `Analyse en cours : ${a.total ? `${a.fait} sur ${a.total} applications` : a.etape}.` : etat.alertes ? `${pluriel(etat.alertes, 'élément')} à vérifier. Désinstallez ce que vous ne connaissez pas.` : 'Rien de suspect trouvé. Cela ne prouve pas que le téléphone est sain : continuez les étapes.',
      !a.enCours && etat.alertes > 0 && bouton('Voir les alertes', () => aller(alertesDe('applications') ? 'applications' : 'fichiers'), 'fort')),
    etape('droits', 'Retirez les droits dangereux', 'Voyez quelles applications peuvent lire votre écran, vos SMS ou vos notifications.', bouton('Voir ces applications', () => aller('comptes'))),
    etape('renvois', 'Arrêtez les renvois d\'appel', 'Un voleur peut recevoir vos appels et vos codes à votre place. Nguba prépare le code, vous appuyez sur « Appeler ».', h('div', { class: 'boutons' }, bouton('Voir les renvois', composer('*#21#')), bouton('Tout annuler', composer('##002#')))),
    etape('mots', 'Changez vos mots de passe', 'Depuis un autre téléphone ou un ordinateur, pas depuis celui-ci. Commencez par votre e-mail : il permet de changer tous les autres. Puis la banque et les réseaux sociaux.'),
    etape('preuves', 'Gardez les preuves', 'Notez les numéros, les heures et les montants, et gardez les messages reçus. Ils servent à votre banque et à la police.'),
    h('section', { class: 'carte' }, h('h2', {}, 'Pour finir'), h('p', { class: 'muet' }, 'Rétablissez Internet quand les applications dangereuses sont parties. Ouvrez ensuite WhatsApp, Réglages, « Appareils connectés », et déconnectez tout ce que vous ne reconnaissez pas.'),
      confirmer('Rétablir Internet', a.enCours ? 'L\'analyse n\'est pas finie : rétablir ?' : 'Confirmer', () => appel('urgenceFinir'), 'Internet est rétabli', 'fort')),
  ];
};
VUES.donne = async () => [
  titre('J\'ai donné un code ou de l\'argent'),
  h('section', { class: 'carte avis' }, h('h2', {}, icone('appel'), 'Appelez d\'abord'), h('p', {}, 'Votre banque ou votre opérateur de mobile money, tout de suite. Demandez de bloquer le compte. Prenez le numéro sur votre carte ou un ancien relevé, jamais dans un message reçu.')),
  h('section', { class: 'carte' }, h('h2', {}, 'Ensuite'), etapes([
    'Changez le code ou le mot de passe donné, et tous les comptes qui avaient le même. Commencez par votre e-mail.',
    'Si c\'était un code WhatsApp, inscrivez-vous de nouveau avec votre numéro : le voleur est déconnecté. Prévenez vos contacts.',
    'Notez les numéros, les heures et les montants, et gardez les messages. Ils servent à la banque et à la police.',
    'Ne répondez plus. Un second escroc peut promettre de récupérer votre argent contre des frais.'])),
  partie('Vérifier ce téléphone', liste(
    ligne({ icone: 'oeil', nom: 'Mes comptes', detail: 'Qui peut lire vos codes, vos SMS ou votre écran', clic: () => aller('comptes') }),
    ligne({ icone: 'appel', nom: 'Vos appels sont-ils renvoyés ?', detail: 'Compose *#21#', clic: agir('composer', { code: '*#21#' }) }),
    ligne({ icone: 'alerte', nom: 'On m\'a fait installer une application', detail: 'Couper Internet et tout analyser', clic: () => aller('urgence', 'telephone') }))),
];
VUES.pris = async () => [
  titre('On me prend mon téléphone'),
  etat.alarme ? h('button', { class: 'btn alarme', clic: async () => { await appel('alarmeActiver', { oui: false }).catch(echec); setTimeout(() => rafraichir().catch(echec), 400); } }, 'Arrêter la sirène')
    : h('button', { class: 'btn alarme', clic: async () => { await appel('sirene').catch(echec); setTimeout(() => rafraichir().catch(echec), 400); } }, 'Faire sonner la sirène'),
  h('p', {}, 'Elle sonne au maximum, même en silencieux, pendant 10 minutes ou jusqu\'au prochain déverrouillage. Donnez le téléphone si on vous menace : il se remplace.'),
  h('section', { class: 'carte' }, h('h2', {}, 'Il est déjà parti ?'), etapes([
    'Depuis un autre téléphone, envoyez-lui votre mot secret suivi de « position » ou « alarme », si vous l\'avez préparé.',
    'Ouvrez google.com/android/find pour le verrouiller ou l\'effacer.',
    'Demandez à votre opérateur de bloquer la carte SIM, et à votre banque de bloquer le mobile money.',
    'Portez plainte avec le numéro IMEI écrit sur la boîte.'])),
  liste(ligne({ icone: 'message', nom: 'Préparer les ordres par SMS secret', detail: 'À faire avant d\'en avoir besoin', clic: () => aller('perdu') }),
    ligne({ icone: 'cloche', nom: 'Alarme antivol', detail: 'Sonne si on prend votre téléphone posé', clic: () => aller('alarme') })),
];

/* ---------- mes applications ---------- */
const TRIS = [
  ['risque', 'Risque', () => 0, null],
  ['date', 'Date', (a, b) => b.maj - a.maj, x => x.maj ? `${x.maj > x.installee ? 'Mise à jour' : 'Installée'} ${quand(x.maj)}` : ''],
  ['taille', 'Taille', (a, b) => b.size - a.size, x => taille(x.size)],
  ['droits', 'Droits', (a, b) => b.permissions.length - a.permissions.length, x => pluriel(x.permissions.length, 'droit sensible', 'droits sensibles')],
];
const averifier = x => x.level !== 'sain' && !x.confiance;
const FILTRES = [
  ['groupes', 'Toutes', () => true],
  ['installees', 'Installées', x => x.origin !== 'systeme'],
  ['externe', 'Hors magasin', x => x.origin === 'externe'],
  ['controle', 'Droits étendus', x => x.origin !== 'systeme' && x.permissions.some(p => p.group === 'controle')],
  ['systeme', 'Système', x => x.origin === 'systeme'],
];
/** Applications cochées pour une désinstallation groupée ; `null` : pas de choix en cours. */
let choisies = null;
let filtre = 'groupes', recherche = '', tri = 'risque', outils = false, voirSysteme = false;
VUES.applications = async () => {
  const toutes = (await appel('applications')).sort((a, b) => RANG[b.level] - RANG[a.level] || b.score - a.score || a.label.localeCompare(b.label, 'fr'));
  if (!toutes.length) return [titre('Mes applications'), vide('applications', 'Pas encore d\'analyse', 'Lancez une analyse pour voir ce que chaque application peut faire.'), h('button', { class: 'btn fort', disabled: !etat.noyau, clic: () => analyser(false) }, 'Analyser maintenant')];
  const zone = h('div', { class: 'pile' }), pied = h('div', { class: 'pied' });
  const montrerPied = () => remplacer(pied, ...aplatir(!choisies ? [] : [
    h('p', { class: 'muet' }, 'Android vous demandera de confirmer pour chaque application.'),
    h('div', { class: 'boutons' }, h('button', { class: 'btn', clic: () => { choisies = null; montrer(); } }, 'Annuler'),
      h('button', { class: 'btn danger', disabled: !choisies.size, clic: () => { const paquets = Array.from(choisies); choisies = null; montrer(); appel('desinstallerPlusieurs', { paquets }).catch(echec); } }, `Désinstaller (${choisies.size})`))]));
  const montrer = () => {
    montrerPied();
    const [, , comparer, mesure] = TRIS.find(x => x[0] === tri);
    const f = FILTRES.find(x => x[0] === filtre)[2];
    const q = recherche.toLowerCase();
    const l = toutes.filter(x => f(x) && (!q || (x.label + ' ' + x.package).toLowerCase().includes(q)) && (!choisies || x.origin !== 'systeme')).sort(comparer);
    const rang = x => choisies ? caseApplication(x, mesure, montrerPied) : ligne({
      court: true, vignette: vignetteApplication(x.package, x.label), nom: brut(x.label),
      detail: mesure && mesure(x) ? mesure(x) : x.confiance ? 'Vous lui faites confiance' : x.threats.length ? x.threats[0].name : x.level === 'sain' ? ORIGINES[x.origin] : h('span', { class: 'phrase1' }, x.reasons[0].text),
      puce: averifier(x) ? NIVEAUX[x.level] : undefined, tonPuce: x.level, clic: () => aller('application', x.package),
    });
    const groupe = (nom, m) => m.length > 0 && partie(nom, liste(m.map(rang)));
    if (!l.length) return remplacer(zone, vide('info', 'Aucune application', 'Rien ne correspond à cette recherche.'));
    if (choisies || filtre !== 'groupes') return remplacer(zone, liste(l.map(rang)));
    const calmes = l.filter(x => !averifier(x)), systeme = calmes.filter(x => x.origin === 'systeme');
    remplacer(zone, ...aplatir([
      groupe('À retirer', l.filter(x => averifier(x) && x.level === 'malveillant')),
      groupe('À vérifier', l.filter(x => averifier(x) && x.level !== 'malveillant')),
      groupe('Rien à signaler', calmes.filter(x => x.origin !== 'systeme')),
      systeme.length > 0 && liste(h('button', { class: 'ligne', 'aria-expanded': String(voirSysteme || !!q), clic: () => { voirSysteme = !voirSysteme; montrer(); } },
        h('span', { class: 'pic' }, icone('telephone')), h('span', { class: 'texte' }, h('div', { class: 'nom' }, 'Applications du système'), h('div', { class: 'muet' }, pluriel(systeme.length, 'application'))), icone(voirSysteme || q ? 'haut' : 'bas')),
      (voirSysteme || q) && systeme.map(rang))]));
  };
  const champ = h('input', { type: 'search', placeholder: 'Chercher une application', 'aria-label': 'Chercher une application' });
  champ.value = recherche;
  champ.addEventListener('input', () => { recherche = champ.value; montrer(); });
  const puces = (l, actif, faire) => { const b = h('div', { class: 'filtres' }, l.map(([id, nom, f]) => h('button', { 'aria-pressed': String(id === actif()),
    clic: ev => { faire(id); for (const x of b.children) x.setAttribute('aria-pressed', String(x === ev.currentTarget)); montrer(); } }, nom))); return b; };
  const tiroir = h('section', { class: 'carte', hidden: !outils && !choisies && filtre === 'groupes' && tri === 'risque' },
    h('h3', {}, 'Montrer'), puces(FILTRES, () => filtre, id => { filtre = id; }),
    h('h3', {}, 'Trier par'), puces(TRIS, () => tri, id => { tri = id; }),
    h('div', { class: 'boutons' }, h('button', { class: 'btn', clic: () => { choisies = new Set(); montrer(); } }, 'En choisir plusieurs'), h('button', { class: 'btn', clic: () => aller('historique') }, 'Historique')));
  const ouvrir = h('button', { class: 'rond', 'aria-label': 'Trier et choisir', 'aria-expanded': String(!tiroir.hidden), clic: () => { outils = tiroir.hidden; tiroir.hidden = !outils; ouvrir.setAttribute('aria-expanded', String(outils)); } }, icone('reglages'));
  montrer();
  return [titre('Mes applications'), h('div', { class: 'cherche' }, champ, ouvrir), tiroir, pied, zone];
};
function caseApplication(x, mesure, change) {
  const b = h('button', { class: 'ligne', role: 'checkbox', 'aria-checked': String(choisies.has(x.package)), clic: () => {
    if (!choisies.delete(x.package)) choisies.add(x.package);
    b.setAttribute('aria-checked', String(choisies.has(x.package)));
    change();
  } }, vignetteApplication(x.package, x.label), h('span', { class: 'texte' }, h('div', { class: 'nom' }, brut(x.label)), h('div', { class: 'muet' }, mesure ? mesure(x) : taille(x.size))),
    h('span', { class: 'case' }, icone('ok')));
  return b;
}

/* ---------- une application ---------- */
const VERDICTS = {
  malveillant: ['Cette application est dangereuse', 'Elle correspond à une menace connue. Retirez-la.'],
  suspect: ['Cette application est suspecte', 'Aucune menace connue, mais plusieurs indices inquiétants. Retirez-la si vous ne savez pas d\'où elle vient.'],
  attention: ['À surveiller, rien de prouvé', 'Vérifiez que vous avez bien voulu installer cette application et lui donner ces droits.'],
  sain: ['Rien à signaler', 'Nguba n\'a rien trouvé d\'inquiétant dans cette application.'],
};
VUES.application = async paquet => {
  const x = (await appel('applications')).find(a => a.package === paquet);
  if (!x) return [titre('Application'), vide('ok', 'Application supprimée', 'Elle n\'est plus sur ce téléphone.')];
  const systeme = x.origin === 'systeme', grave = RANG[x.level] > 1, espion = espionne(x) && !systeme;
  const [phrase, conseil] = essaiSeul(x) ? ['Un fichier de test', 'C\'est un fichier de test antivirus, sans danger.']
    : x.level === 'malveillant' && espionne(x) ? ['C\'est un logiciel espion connu', x.origin === 'externe' ? 'Il ne vient pas d\'un magasin d\'applications. Quelqu\'un a pu l\'installer pour vous surveiller.' : 'Quelqu\'un a pu l\'installer pour vous surveiller.'] : VERDICTS[x.level];
  const inquietants = x.reasons.filter(r => r.points > 0);
  return [
    titre(brut(x.label)),
    h('section', { class: 'verdict' }, h('div', { class: 'cote' }, vignetteApplication(x.package, x.label), h('div', {}, h('span', { class: 'puce ' + x.level }, NIVEAUX[x.level]))), h('h2', {}, phrase), h('p', { class: 'muet' }, conseil)),
    x.confiance && h('p', {}, 'Vous lui faites confiance : Nguba ne vous alerte plus à son sujet.'),
    espion && h('section', { class: 'carte avis' }, h('h2', {}, 'Avant de la retirer'),
      h('p', {}, 'Ce genre d\'application est souvent installé par un proche, qui verra qu\'elle a disparu. Si cette personne vous fait peur, demandez d\'abord conseil à une association d\'aide aux victimes, depuis un autre téléphone.')),
    h('div', { class: 'pied' },
      !systeme && grave && h('button', { class: 'btn fort', clic: agir('desinstaller', { paquet }) }, 'Désinstaller'),
      grave && h('button', { class: 'btn', clic: () => aller('internet', { package: x.package, label: x.label }) }, 'Couper seulement son Internet'),
      (x.level === 'attention' || x.level === 'suspect') && h('button', { class: 'btn', clic: async () => { await appel('confiance', { paquet, oui: !x.confiance }).catch(echec); await rafraichir(); } }, x.confiance ? 'Ne plus faire confiance' : 'Je la connais')),
    (x.threats.length > 0 || inquietants.length > 0) && partie('Ce que Nguba a vu', h('section', { class: 'carte' },
      x.threats.map(t => h('div', {}, h('div', { class: 'nom' }, t.name), h('p', { class: 'muet phrase1' }, t.detail))), inquietants.map(r => h('p', { class: 'phrase1' }, r.text)))),
    liste(
      !grave && ligne({ icone: 'reseau', nom: 'Accès à Internet', detail: 'Protéger, couper, ou laisser hors protection', clic: () => aller('internet', { package: x.package, label: x.label }) }),
      ligne({ icone: 'reglages', nom: 'Gérer ses droits', detail: 'Dans les réglages d\'Android', clic: agir('reglagesApplication', { paquet }) }),
      repliable(`Ce qu'elle peut demander (${x.permissions.length})`, x.permissions.length ? h('div', { class: 'droits' }, x.permissions.map(p => h('span', {}, p.label))) : h('p', { class: 'muet' }, 'Aucun droit sensible.')),
      repliable('Détails techniques', barreRisque(x),
        x.reasons.map(r => h('div', { class: 'raison' }, h('b', { class: r.points < 0 ? 'bon' : '' }, (r.points > 0 ? '+' : '−') + Math.abs(r.points)), h('span', {}, r.text))),
        h('p', { class: 'muet' }, `${ORIGINES[x.origin]} · ${taille(x.size)}`),
        h('p', { class: 'technique' }, `${x.package} ${x.version}`), h('p', { class: 'technique' }, `SHA-256 ${x.sha256}`),
        x.signers.map(s => h('p', { class: 'technique' }, `Certificat ${s}`)), h('p', { class: 'technique' }, `Android visé : API ${x.target_sdk} · ${pluriel(x.scanned, 'élément analysé', 'éléments analysés')}`))),
    !systeme && !grave && h('button', { class: 'btn danger', clic: agir('desinstaller', { paquet }) }, 'Désinstaller'),
  ];
};

/* ---------- réglages ---------- */
const DROITS = [
  ['notifications', 'Notifications', 'Pour vous prévenir d\'un danger'],
  ['fichiers', 'Accès aux fichiers', 'Pour vérifier ce que vous recevez et téléchargez'],
  ['utilisation', 'Données d\'utilisation', 'Pour savoir qui utilise la caméra et le micro'],
  ['batterie', 'Fonctionner sans restriction', 'Évite que le téléphone coupe la surveillance pour économiser la batterie'],
];
const ligneDroit = ([quoi, nom, detail]) => { const oui = etat.autorisations[quoi]; return ligne({ icone: oui ? 'ok' : 'info', ton: oui ? 'ok' : 'attention', nom, detail, puce: oui ? 'Accordé' : 'À accorder', tonPuce: oui ? 'ok' : 'attention', clic: agir('autoriser', { quoi }) }); };
const THEMES = [['cobalt', 'Cobalt'], ['violet', 'Graphite'], ['clair', 'Clair'], ['contraste', 'Contraste'], ['auto', 'Comme le téléphone']];
VUES.reglages = async () => {
  const r = etat.reglages, manque = DROITS.filter(d => !etat.autorisations[d[0]]).length;
  const nomLangue = { auto: 'langue du téléphone', fr: 'français', en: 'anglais' }[r.langue], nomTaille = (TAILLES.filter(t => t[0] === r.taille)[0] || TAILLES[0])[1];
  return [
    titre('Réglages'),
    partie('Couleurs', h('div', { class: 'themes' }, THEMES.map(([id, nom]) => h('button', { class: id, 'aria-pressed': String(r.theme === id), clic: () => regler('theme', id) }, h('i', {}), h('span', {}, nom))))),
    liste(
      ligne({ icone: 'texte', nom: 'Texte et langue', detail: `${dire('Texte')} ${dire(nomTaille).toLowerCase()}, ${dire(nomLangue)}`, clic: () => aller('reglages-texte') }),
      inter('simple', 'Affichage simple', 'Un accueil avec l\'essentiel et de gros boutons'),
      !r.simple && ligne({ icone: 'accueil', nom: 'Personnaliser l\'accueil', detail: 'Choisir les raccourcis et leur ordre', clic: () => aller('personnaliser') }),
      ligne({ icone: 'cadenas', nom: 'Verrou de Nguba', detail: etat.verrou.actif ? 'Code demandé à l\'ouverture' : 'Un code ou votre empreinte pour ouvrir Nguba', clic: () => aller('verrou-reglages') })),
    liste(
      ligne({ icone: 'info', nom: 'Autorisations', detail: manque ? `${manque} à accorder` : 'Tout est accordé', puce: manque ? String(manque) : undefined, tonPuce: 'attention', clic: () => aller('autorisations') }),
      ligne({ icone: 'batterie', nom: 'Analyses et batterie', detail: r.nuit ? 'La nuit, pendant la charge' : 'Analyse de nuit arrêtée', clic: () => aller('batterie') }),
      ligne({ icone: 'base', nom: 'Mises à jour', detail: etat.nouvelleVersion ? `Nguba ${etat.nouvelleVersion.version} est disponible` : etat.derniereMaj ? `Dernière vérification ${quand(etat.derniereMaj)}` : 'Jamais vérifiées depuis l\'installation', puce: etat.nouvelleVersion ? '1' : undefined, clic: () => aller('majs') })),
    liste(
      ligne({ icone: 'aide', nom: 'Aide', detail: 'Questions, mots difficiles et marches à suivre', clic: () => aller('aide') }),
      ligne({ icone: 'horloge', nom: 'Journal', detail: 'Tout ce que Nguba a fait', clic: () => aller('journal') }),
      ligne({ icone: 'oeil', nom: 'Vie privée et à propos', detail: 'Ce que Nguba lit, garde et envoie', clic: () => aller('apropos') })),
  ];
};
VUES['reglages-texte'] = async () => [
  titre('Texte et langue'),
  partie('Taille du texte', choix(TAILLES, etat.reglages.taille, v => regler('taille', v))),
  partie('Langue', choix([['auto', 'Celle du téléphone'], ['fr', 'Français'], ['en', 'English']], etat.reglages.langue, v => regler('langue', v))),
];
VUES.autorisations = async () => [
  titre('Autorisations'),
  h('p', { class: 'muet' }, 'Vous pouvez refuser : Nguba marchera, mais verra moins de choses.'),
  liste(DROITS.map(ligneDroit)),
  liste(ligne({ icone: 'aide', nom: 'Android refuse une autorisation', detail: 'La marche à suivre', clic: () => aller('guide', 'restreints') })),
];
VUES.batterie = async () => [
  titre('Analyses et batterie'),
  liste(
    inter('nuit', 'Analyse complète la nuit', 'Entre 23 h et 6 h, seulement si le téléphone est en charge'),
    inter('economie', 'Ménager la batterie', 'Sous 20 % de batterie, Nguba espace ses relevés'),
    ligneDroit(DROITS[3])),
];
VUES.majs = async () => {
  const n = etat.noyau;
  /** Bouton qui dit qu'il cherche, puis ce qu'il a trouvé. */
  const chercher = (nom, action, rate) => { const b = h('button', { class: 'btn', disabled: !n, clic: async () => {
    b.disabled = true;
    ecrire(b, 'Recherche en cours');
    try { await action(); } catch (e) { bulle(rate + e.message); }
    await rafraichir();
  } }, nom); return b; };
  return [
    titre('Mises à jour'),
    partie('Version de Nguba', carteVersion() || h('section', { class: 'carte' }, h('p', {}, `Version ${etat.version}`),
      chercher('Chercher une nouvelle version', async () => { if (!await appel('versionChercher')) bulle('Vous avez la dernière version'); }, 'Recherche impossible : '))),
    partie('Listes de menaces', h('section', { class: 'carte' }, n
      ? h('p', {}, `${nombre(n.rules)} règles du ${versionDate(n.rules_version)}, ${n.families} familles d'applications malveillantes et espionnes du ${versionDate(n.families_version)}, ${nombre(n.sites)} sites d\'arnaque du ${versionDate(n.sites_version)}.`) : h('p', {}, 'Chargement'),
      h('p', { class: 'muet' }, etat.derniereMaj ? `Dernière vérification ${quand(etat.derniereMaj)}` : 'Jamais vérifiées depuis l\'installation'),
      chercher('Mettre à jour maintenant', async () => bulle(await appel('majSignatures')), 'Mise à jour impossible : '))),
    liste(inter('majAuto', 'Mise à jour automatique', 'Les listes de menaces, et les nouvelles versions de Nguba par Wi-Fi')),
  ];
};
VUES.apropos = async () => [
  titre('Vie privée et à propos'),
  liste(
    ligne({ icone: 'oeil', nom: 'Vie privée', detail: 'Ce que Nguba lit, garde et envoie', clic: () => aller('confidentialite') }),
    ligne({ icone: 'cle', nom: 'Contrôler Nguba', detail: 'Vérifier que cette application n\'a pas été modifiée', clic: () => aller('controle') }),
    ligne({ icone: 'reglages', nom: 'Diagnostic', detail: 'Vérifier que Nguba marche bien sur ce téléphone', clic: () => aller('diagnostic') })),
  h('section', { class: 'carte' },
    h('div', { class: 'marque' }, h('img', { src: 'logo.svg', alt: '' }), 'Nguba'),
    h('p', {}, `Version ${etat.version}. Créé par METSIEM Éric Gabriel. Licence Apache 2.0.`),
    h('p', { class: 'muet' }, 'Tout est analysé sur ce téléphone : aucune application, aucun fichier et aucun résultat n\'est envoyé. Nguba se connecte seulement pour télécharger les listes de menaces et ses nouvelles versions, et tester votre réseau. Sa protection réseau transmet les questions de vos applications aux serveurs de noms de votre réseau, comme sans elle.'),
    h('p', { class: 'muet' }, 'Avec YARA-X (VirusTotal, BSD), les règles de ReversingLabs (MIT), de Telekom Security (MIT), Volexity et WithSecure (BSD), Sekoia.io (DRL 1.1), les listes d\'Echap (CC BY 4.0), ESET (BSD), MVT (MIT), Amnesty International (CC BY 2.0) et PRODAFT (MIT), les sites d\'arnaque de Phishing.Database (MIT), les serveurs de publicité d\'AdAway (CC BY 3.0, liste modifiée), d\'Anudeep ND et de Steven Black (MIT) et des modèles entraînés sur EMBER2024 (Apache 2.0) et SOREL-20M, utilisé avec l\'autorisation écrite de Sophos Limited. Sophos est une marque déposée de Sophos Limited. Police Atkinson Hyperlegible Next, du Braille Institute (OFL 1.1).')),
];
