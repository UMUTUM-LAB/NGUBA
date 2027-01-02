---
title: "Nguba — Politique de confidentialité"
subtitle: "En vigueur à partir de la version 0.17.0"
author: "METSIEM Éric Gabriel"
lang: fr
---

# En bref

Nguba fonctionne **entièrement sur votre ordinateur**. Il n'a pas de compte utilisateur et n'envoie jamais vos fichiers. Les connexions sortantes servent à télécharger des mises à jour et des données publiques, comme décrit ci-dessous.

Une seule exception, **jamais sans votre accord** : la case **Aider à améliorer Nguba** est cochée dans l'assistant du premier lancement, et vous pouvez la décocher. Si vous la laissez, le premier rapport vous est montré en entier et rien ne part tant que vous ne l'avez pas accepté. Ensuite, ou si vous cochez **Réglages › Envoyer mes activités**, Nguba envoie une fois par semaine un rapport sans données personnelles, pour corriger les fausses alertes et les pannes.

Responsable : METSIEM Éric Gabriel, créateur et éditeur de Nguba.

# Ce que le logiciel traite sur votre ordinateur

Pour vous protéger, le logiciel lit et enregistre localement :

| Données | Pourquoi | Où | Durée |
|---|---|---|---|
| Contenu des fichiers analysés | Détecter les virus | lus en mémoire, non conservés | le temps de l'analyse |
| Fichiers dangereux | Quarantaine | `%ProgramData%\Nguba\Quarantine` | jusqu'à suppression par vous |
| Copies de vos documents | Coffre anti-rançongiciel | `%ProgramData%\Nguba\Vault` | 5 versions par fichier, 5 Go au total (réglable, désactivable) |
| Journal des événements (chemins des fichiers, noms des programmes) | Historique, notifications | `events.jsonl` | rotation automatique à 5 Mo |
| Connexions réseau des programmes, octets échangés, noms de domaine du cache DNS | Confidentialité, intelligence réseau | `net-usage.json`, `intel-state.json` | jusqu'à réinitialisation |
| Accès caméra et micro (lus dans le registre de Windows) | Onglet Caméra et micro | non copiés, lus à l'affichage | — |
| Appareils du réseau local (adresses IP et MAC, noms) | Appareils connus, alertes | `devices.json` | jusqu'à suppression |
| Captures de trafic (si vous en lancez) | Analyse du trafic | `captures\*.pcapng` | jusqu'à suppression par vous ; les mots de passe détectés en clair ne sont jamais enregistrés |
| Périmètre réseau et journal d'audit | Traçabilité de vos analyses | `net-scope.json`, `net-audit.jsonl` | jusqu'à suppression |

Ces données ne quittent pas votre ordinateur, sauf ce que décrit « Envoi facultatif des activités » si vous l'avez accepté. Sur un ordinateur partagé, le journal des événements et l'index du coffre sont lisibles par les autres utilisateurs de la machine (voir le rapport de sécurité, constat CD-09) : une prochaine version les séparera par utilisateur.

# Ce qui est envoyé sur Internet

| Connexion | Quand | Ce qui est envoyé | Destinataire |
|---|---|---|---|
| Mise à jour des règles | toutes les 6 h (service) ou sur demande | une requête de téléchargement ; aucune donnée personnelle | GitHub (`raw.githubusercontent.com`) |
| Mise à jour de l'application | sur demande (Réglages) | une requête de téléchargement | GitHub |
| Clé de secours | quand vous la créez | une requête de téléchargement | GitHub |
| Listes de blocage | une fois par jour, et sur demande | une requête de téléchargement | abuse.ch (Feodo Tracker) |
| Base des opérateurs (ASN) | sur demande (environ 40 Mo) | une requête de téléchargement | GitHub (projet ip-location-db) |
| Recherche de failles (CVE) | après un scan réseau ou sur demande | **le nom et la version des logiciels trouvés** (par exemple « openssh 8.2 ») ; jamais d'adresse IP ni de nom d'appareil | NVD (`services.nvd.nist.gov`), CISA (catalogue KEV, via GitHub) |
| Envoi des activités | une fois par semaine, **seulement si vous l'avez accepté** | le rapport décrit ci-dessous | l'éditeur de Nguba, hébergé par Cloudflare |
| Analyses réseau | quand vous les lancez | sondes vers les appareils de **votre** périmètre seulement | vos appareils |

Comme pour tout site web, ces serveurs voient l'adresse IP publique de votre connexion et l'identifiant logiciel `Nguba/<version>`. Leurs propres politiques de confidentialité s'appliquent (GitHub, abuse.ch, NIST/NVD).

La géolocalisation des adresses et la vérification des listes de blocage sont faites **hors ligne** : le logiciel n'envoie à personne les adresses avec lesquelles votre ordinateur communique.

## Envoi facultatif des activités

**Envoyé** : version de Nguba, de Windows et des signatures ; règles qui ont donné une alerte, gravité, score, suite donnée et nombre de fois ; vos « fichiers autorisés » et « c'est normal » ; nombre d'analyses, de fichiers analysés, de pannes et d'échecs de mise à jour ; dates du premier et du dernier jour couverts. Pour un programme signalé : son empreinte (SHA-256), la sorte de dossier où il se trouve (par exemple « téléchargements »), et son nom seulement s'il est dans les dossiers de Windows ou dans « Program Files ».

**Jamais envoyé** : vos fichiers, leur nom ou leur chemin, les lignes de commande, votre nom, celui de l'ordinateur, les comptes, les adresses, les sites et les appareils du réseau. Un nom de programme qui contient votre nom de compte ou celui de l'ordinateur est masqué.

**Base légale et durée** : votre accord. Les rapports sont gardés 12 mois dans l'Union européenne, puis effacés. Chaque rapport porte un numéro tiré au sort, différent à chaque envoi : il évite de compter deux fois le même, sans relier vos rapports entre eux. Votre adresse IP sert, le temps de la réception, à limiter les abus ; l'éditeur ne la garde pas.

**Arrêter** : décochez la case. Le rapport en attente est effacé et les jours passés ne seront pas envoyés plus tard. **Voir le dernier rapport** montre ce qui est parti. Un rapport déjà reçu ne peut pas être retrouvé pour vous, car rien ne dit de qui il vient. Si Nguba veut un jour envoyer une donnée de plus, il vous redemandera votre accord.

# Vos droits et vos choix

- Désactiver le coffre de documents, la récupération automatique, les alertes ou les notifications : **Réglages**.
- Supprimer vos données : désinstallez le logiciel, puis supprimez `%ProgramData%\Nguba` et `%LOCALAPPDATA%\Nguba`.
- Bloquer les connexions sortantes : vous pouvez interdire au logiciel l'accès à Internet dans votre pare-feu ; il continuera de protéger avec les règles déjà installées.

L'éditeur ne reçoit rien qui permette de vous reconnaître : il ne peut donc pas retrouver, rectifier ou effacer un rapport en particulier. Pour toute question : utilisez le dépôt du projet ou l'adresse indiquée dans `SECURITY.md`.

# Analyse réseau et respect de la loi

Les fonctions d'analyse réseau ne doivent être utilisées que sur des réseaux et appareils que vous possédez, ou pour lesquels vous disposez d'une autorisation écrite. Le logiciel vous aide à le prouver : chaque action, autorisée ou refusée, est inscrite dans le journal d'audit avec la date, l'utilisateur et la cible. Les captures de trafic peuvent contenir des données personnelles de tiers : conservez-les le moins longtemps possible et seulement dans le cadre de votre mission.

# Évolutions

Toute nouvelle connexion sortante ou toute nouvelle donnée conservée sera ajoutée à ce document et signalée dans le journal des modifications (`CHANGELOG.md`) avant d'être publiée.
