---
title: "Nguba pour ordinateur : mode d'emploi"
subtitle: "Version 2.1.1 pour Windows"
author: "METSIEM Éric Gabriel"
lang: fr
---

# Bienvenue

Nguba protège votre ordinateur Windows. Pour l'application du téléphone, voyez le [mode d'emploi Android](manuel-android.md). Sur l'ordinateur, Nguba fait trois choses :

- il **arrête les virus** : chaque nouveau fichier est vérifié, et les fichiers dangereux sont enfermés dans une « quarantaine » où ils ne peuvent plus nuire ;
- il **surveille votre réseau** : il vous montre les appareils connectés chez vous, avec qui vos programmes communiquent, et il vous prévient quand quelque chose change ;
- il **protège vos documents et votre vie privée** : copie de sauvegarde de vos documents en cas de rançongiciel, alerte quand un programme envoie beaucoup de données, liste des programmes qui utilisent la caméra ou le micro.

Ce mode d'emploi explique chaque écran avec des mots simples. Vous n'avez pas besoin de connaissances en informatique.

> **Les images de ce guide** montrent l'application remplie avec des exemples (noms de fichiers, adresses, pays). Sur votre ordinateur, vous verrez vos propres informations.

## Ce qu'il vous faut

- Un ordinateur sous **Windows 10 (version 2004 ou plus récente) ou Windows 11**, 64 bits.
- Environ 500 Mo d'espace libre pour installer le logiciel (le téléchargement fait 142 Mo), plus la place du coffre de documents (5 Go au maximum par défaut, réglable).
- Un compte qui peut donner l'**autorisation administrateur** : certaines actions (activer la protection, restaurer un fichier) affichent la fenêtre bleue ou jaune de Windows « Voulez-vous autoriser cette application à apporter des modifications ? ». Répondez **Oui** quand c'est vous qui venez de demander l'action.

## Les mots à connaître

| Mot | Ce que cela veut dire |
|---|---|
| Analyse | Vérification de fichiers à la recherche de virus |
| Quarantaine | Coffre fermé où sont rangés les fichiers dangereux. Ils ne peuvent plus s'ouvrir ni se lancer |
| Protection en temps réel | Vérification automatique de chaque nouveau fichier, sans rien faire de votre part |
| Rançongiciel | Programme qui chiffre vos documents pour vous demander une rançon |
| Coffre de documents | Copies de vos documents, gardées à l'abri pour pouvoir les récupérer |
| Périmètre autorisé | Liste des réseaux et appareils que vous avez le droit d'analyser (votre maison, votre entreprise) |
| Signatures / règles | Descriptions des virus connues du logiciel, mises à jour automatiquement |

# Installer et démarrer

## Avec l'installateur (conseillé)

1. Téléchargez Nguba depuis [sa page web](https://umutum-lab.github.io/NGUBA/#telecharger). Ne prenez jamais une copie reçue par message. Si le fichier n'apparaît pas, ouvrez la liste des téléchargements du navigateur (**Ctrl + J**) : il attend parfois que vous choisissiez **Conserver**, car Nguba est encore peu connu.
2. Ouvrez le fichier `Nguba-Setup`, suivi du numéro de version.
3. Si Windows affiche « Windows a protégé votre ordinateur », cliquez sur **Informations complémentaires** puis **Exécuter quand même**. Cet avertissement apparaît parce que le logiciel n'est pas encore signé par un certificat.
4. Windows demande l'autorisation administrateur : répondez **Oui**. Nguba s'installe, ajoute un raccourci au menu Démarrer et active la protection.

Gardez **Microsoft Defender** actif : Nguba s'ajoute à lui et ne le remplace pas.

## Sans installation (archive .zip)

1. Prenez `nguba-windows-x64.zip` sur la [page des versions](https://github.com/UMUTUM-LAB/NGUBA/releases/latest).
2. Décompressez l'archive dans un dossier durable, par exemple `C:\Nguba`. Ne lancez pas le programme directement depuis l'archive.
3. Double-cliquez sur **`nguba-ui.exe`**.

Les trois programmes (`nguba-ui.exe`, `nguba.exe`, `nguba-service.exe`) doivent rester ensemble dans le même dossier.

## L'assistant de premier lancement

Au premier lancement, un assistant en quatre étapes vous accueille.

![L'assistant de bienvenue](images/01-assistant-bienvenue.jpg)

1. **Bienvenue** : cliquez sur **Commencer**.
2. **Protection** : l'assistant active la protection en temps réel. Windows demande l'autorisation administrateur : répondez **Oui**.
3. **Réseau** : l'assistant ajoute votre réseau local (votre box, vos appareils) au périmètre autorisé, pour que la vue Réseau puisse les montrer.
4. **Préférences** : choisissez si vous voulez les notifications Windows et le lancement avec Windows (recommandé). La case **Aider à améliorer Nguba** est cochée : juste après l'assistant, le premier rapport vous est montré en entier et rien ne part si vous choisissez **Ne rien envoyer**. Pour ne pas le voir, décochez la case. Voir [Réglages](#réglages). Cliquez sur **Terminer et lancer une analyse rapide**.

![Dernière étape : vos préférences](images/02-assistant-preferences.jpg)

Vous pouvez cliquer sur **Passer** à tout moment ; tous ces choix restent modifiables dans **Réglages**.

## Près de l'horloge

Quand vous fermez la fenêtre, Nguba **continue de veiller** : son icône reste près de l'horloge, en bas à droite de l'écran. Un **clic droit** sur l'icône propose : **Ouvrir**, **Analyse rapide**, **Quitter**. La protection en temps réel, elle, est assurée par un service Windows : elle continue même si vous quittez l'interface.

# L'écran d'accueil

![Accueil : le centre de sécurité](images/03-accueil.jpg)

L'accueil répond à une seule question : **suis-je protégé ?**

- **En haut**, le grand bouclier et la phrase « Vous êtes protégé » (en vert), ou un message en orange ou rouge qui dit exactement quoi faire. Le **niveau de sécurité** sur 100 résume l'état de l'ordinateur. Les boutons **Désactiver** / **Activer la protection** et **Analyse rapide** sont toujours à portée de main.
- **Quatre cartes** :
  - **Virus reconnus** : nombre de familles de virus connues et date de la dernière mise à jour. Le lien **Mettre à jour** force une mise à jour immédiate.
  - **Menaces arrêtées** : ce qui a été bloqué ces derniers jours.
  - **En quarantaine** : nombre de fichiers isolés ; **Voir les fichiers isolés** ouvre la quarantaine.
  - **Connexions Internet** : nombre de programmes qui communiquent en ce moment, et dans combien de pays.
- **Communications en direct** : une carte du monde montre en temps réel les pays avec lesquels votre ordinateur échange.
- **Modules de défense** : un voyant par protection (temps réel, anti-rançongiciel, autoprotection, règles, intelligence réseau, protection avancée). Vert = actif.

**Les couleurs** : vert, tout va bien ; jaune, à vérifier quand vous avez le temps ; rouge, agissez maintenant (le message dit quoi faire).

# Analyser l'ordinateur

## Choisir une analyse

Cliquez sur **Analyse** dans le menu de gauche.

![Les trois types d'analyse](images/04-analyse-choix.jpg)

| Analyse | Ce qu'elle vérifie | Durée |
|---|---|---|
| **Rapide** | Les dossiers sensibles (Téléchargements, Bureau, dossiers temporaires…), les programmes lancés au démarrage et ceux en cours d'exécution | Quelques minutes |
| **Complète** | Tous les fichiers de tous les disques | Une heure ou plus |
| **Personnalisée** | Les dossiers, fichiers ou disques (clé USB) que vous choisissez avec **Ajouter des dossiers…** ou **Ajouter des fichiers…** | Selon la taille |

Laissez cochée la case **Mettre automatiquement les menaces en quarantaine** : c'est le plus sûr.

## Pendant l'analyse

![Analyse en cours](images/05-analyse-en-cours.jpg)

La barre de progression montre le nombre de fichiers vérifiés. Vous pouvez **mettre en pause** ou **arrêter**. Vous pouvez aussi continuer à utiliser votre ordinateur : l'analyse tourne en priorité basse pour ne pas le ralentir.

À la fin, la liste des menaces trouvées s'affiche, avec pour chacune le nom du fichier, le type de menace et ce qui a été fait. Le bouton **Que faire ?** ouvre la fiche du programme concerné.

## Analyses automatiques

![Planification et clés USB](images/06-analyses-automatiques.jpg)

En bas de l'écran Analyse :

- **Analyse planifiée** : choisissez rapide ou complète, chaque jour ou chaque semaine, le jour et l'heure. Si l'ordinateur est éteint à l'heure prévue, l'analyse est faite au démarrage suivant.
- **Analyser les clés USB et disques branchés** : dès qu'un disque apparaît, il est entièrement vérifié, même si la fenêtre est fermée.

Les gros fichiers (plus de 100 Mo) sont analysés aussi, car des virus se gonflent de vide pour passer inaperçus :

- **programmes, installateurs, scripts, archives et images de disque** : lus en entier, jusqu'à 8 Go ;
- **vidéos, musique et photos** : contrôle rapide du début et de la fin, après avoir vérifié que ce n'est pas un programme déguisé ;
- **autres données** : lues en entier jusqu'à 1 Go, contrôle rapide au-delà.

Le résultat dit combien de fichiers ont eu un contrôle rapide ou ont été lus en partie. Comptez quelques secondes de plus par gros fichier, davantage sur un disque dur ancien. Une grosse archive ou image de disque suspecte est signalée mais laissée en place, car elle peut contenir vos données : c'est à vous de décider.

Une seule sorte de fichiers n'est pas analysée, et le résultat la compte :

- **les fichiers « en ligne seulement »** : OneDrive, ou téléphone affiché dans l'Explorateur. Leur contenu n'est pas sur l'ordinateur, et les lire les ferait télécharger. Dans les dossiers surveillés (Téléchargements, Bureau, Documents), ils sont vérifiés dès qu'ils sont téléchargés ; ailleurs, à la prochaine analyse complète.

Cliquez sur **Enregistrer** (Windows demande l'autorisation administrateur).

## Analyse hors ligne pour un virus qui revient

Certains virus se cachent ou se défendent tant que Windows tourne. L'analyse hors ligne examine le disque pendant que Windows est arrêté. Dans **Analyse**, cliquez sur **Choisir une méthode**.

![Les deux méthodes d'analyse hors ligne](images/29-analyse-hors-ligne.jpg)

**Avec Microsoft Defender** (à essayer en premier) : enregistrez vos documents, puis cliquez sur **Redémarrer et analyser**. Le PC redémarre, l'analyse dure environ 15 minutes, puis Windows revient tout seul. Si votre disque est chiffré par BitLocker, laissez cochée la case qui le met en pause. Au retour, la même page montre ce que Defender a signalé.

**Avec la clé de secours Nguba** (si le problème continue, ou si Defender est bloqué) :

1. Branchez une clé USB d'au moins 1 Go, de préférence sur un PC sain. **Tout son contenu sera effacé.**
2. Choisissez-la, puis cliquez sur **Créer la clé de secours**.
3. Sur le PC à vérifier, branchez la clé et cliquez sur **Redémarrer sur la clé**. Dans le menu bleu, choisissez **Utiliser un périphérique**, puis la clé USB. Si Windows ne démarre plus, allumez le PC en appuyant sur la touche du menu de démarrage (souvent F12, F11, F9 ou Échap).
4. Si le disque est chiffré, tapez la clé de récupération BitLocker (48 chiffres). Elle se trouve sur votre compte Microsoft : `aka.ms/myrecoverykey`.
5. Choisissez **Analyse ciblée**. À la fin, vérifiez la liste et confirmez la quarantaine.
6. Choisissez **Redémarrer dans Windows** et retirez la clé. Les fichiers isolés sont dans la Quarantaine de Nguba, et un rapport est écrit sur la clé.

Si la clé répond que Windows est en veille prolongée, redémarrez Windows, choisissez **Redémarrer** (et non **Arrêter**), puis revenez sur la clé.

**Vider la clé** la rend à son usage normal.

La clé fonctionne sur les PC à démarrage UEFI, avec un processeur Intel ou AMD 64 bits. Elle ne voit pas un disque caché par le mode RAID ou Intel VMD du BIOS.

# Comprendre une alerte et agir

Chaque alerte a un bouton **Que faire ?**. Il ouvre la fiche du programme signalé.

![La fiche « Que faire ? »](images/31-que-faire.jpg)

En haut, Nguba donne son **avis** en une phrase. En dessous, vous voyez qui a signé le programme, quand il est arrivé, ce qui le lance, s'il est en cours et à quoi il est connecté. **Tout voir (administrateur)** complète la fiche.

| Bouton | Ce qu'il fait |
|---|---|
| **Mettre en quarantaine** | Arrête le programme, l'enlève du démarrage et l'enferme. Vous pourrez le restaurer |
| **Arrêter** | Le ferme maintenant. Il peut être relancé |
| **Couper d'Internet** | Il reste installé, mais ne peut plus envoyer ni recevoir de données |
| **C'est mon programme** | Nguba ne l'arrête plus. Choisissez-le seulement si vous le connaissez |

**« À vérifier »** : ce programme n'est signé par personne et ressemble beaucoup à des virus connus, mais Nguba n'en est pas certain. Il le laisse en place et vous laisse décider. Si vous ne l'avez pas installé vous-même, mettez-le en quarantaine.

**« Outil à risque »** : c'est le cas des activateurs pirates de Windows et d'Office, souvent livrés avec un virus. Nguba les signale sans les enlever. Mettez-les en quarantaine, puis lancez une analyse complète.

Nguba demande une confirmation avant chaque action, et refuse d'enlever un fichier de Windows, de Microsoft ou de Nguba.

**Vous ne savez pas quoi choisir ?** Suivez l'avis affiché en haut de la fiche. La quarantaine est le choix le plus prudent, car elle s'annule.

# La quarantaine

Un fichier en quarantaine est enfermé et brouillé : il ne peut plus s'ouvrir ni se lancer. Le fichier d'origine a été retiré de son dossier.

![La quarantaine et les fichiers autorisés](images/30-quarantaine.jpg)

Dans **Quarantaine** (menu de gauche), chaque ligne montre le fichier, son emplacement d'origine, la menace et la date. **Détails** affiche le chemin complet, la taille, l'empreinte et toutes les règles. Dans tous les tableaux, tirez le bord droit d'un en-tête pour changer la largeur d'une colonne (double-clic : largeur automatique). Deux autres boutons :

- **Restaurer** : remet le fichier à sa place. Ne le faites que si vous êtes **certain** que le fichier est sain (par exemple un outil que vous connaissez, détecté par erreur). Nguba refuse de restaurer un élément dans un dossier de Windows ou des programmes (message « dossier protégé ») : un tel élément peut avoir été déposé par un logiciel malveillant. Supprimez-le.
- **Supprimer** : efface définitivement le fichier.

Ces deux actions demandent l'autorisation administrateur.

**Fichiers autorisés** : ce sont les fichiers que vous avez restaurés ou reconnus comme vôtres. Nguba ne les reprend plus tant qu'ils ne changent pas. Après une nouvelle version du programme, il faut l'autoriser de nouveau. **Ne plus autoriser** annule votre choix.

# Le réseau

La vue **Réseau** montre les appareils connectés à votre réseau et vérifie leur sécurité.

> **Règle importante.** Nguba n'analyse que les réseaux et appareils de votre **périmètre autorisé** : votre maison, votre entreprise, ou un réseau pour lequel vous avez une autorisation écrite. Chaque action est inscrite dans un **journal d'audit**. Analyser le réseau de quelqu'un d'autre sans son accord est interdit par la loi dans la plupart des pays.

## Le périmètre autorisé

Onglet **Périmètre** : la liste des réseaux que vous avez le droit d'analyser. L'assistant y a ajouté votre réseau local. Pour ajouter un réseau ou une adresse, saisissez-le (par exemple `192.168.1.0/24`) avec une note (« Bureau », « Mission client X ») puis **Ajouter**.

## Découvrir les appareils et les analyser

![Profils d'analyse et appareils découverts](images/07-reseau-profils.jpg)

1. Choisissez un **profil** :
   - **rapide** : les ports les plus courants, en quelques secondes ;
   - **standard** : les services et leurs versions, avec des vérifications de sécurité (recommandé) ;
   - **complet** : tous les ports, long ;
   - **discret** : lent et doux, pour ne pas saturer un petit appareil (caméra, imprimante).
2. Cliquez sur **Découvrir les appareils** pour les lister, puis sur **Scanner ports et failles** pour vérifier leurs ports et services.

**Observer les relations** montre sur la carte du réseau quels appareils se parlent. Un clic droit sur un appareil ouvre sa fiche complète.

## Le bilan de sécurité

![Bilan de sécurité de A à E](images/08-reseau-bilan.jpg)

Chaque appareil reçoit une **note de A (très bien) à E (dangereux)**. Pour chaque problème trouvé (mot de passe par défaut possible, service ancien, partage ouvert…), l'écran explique le risque et **comment le corriger**. Le bouton **CVE** recherche les failles connues des logiciels repérés (base publique NVD).

## Appareils connus

![Appareils connus](images/09-appareils-connus.jpg)

L'onglet **Appareils connus** garde la liste des appareils déjà vus. Quand un **appareil inconnu** se connecte à votre réseau, vous recevez une notification. Marquez vos appareils comme **fiables** et donnez-leur un nom (« Téléphone de Marie »).

Les onglets **Historique** (comparaison avec l'analyse précédente), **Traceroute** (chemin jusqu'à une adresse) et **Connexions** (quel programme parle à quelle adresse) servent aux utilisateurs avancés.

## Rapport d'audit

Le bouton **Rapport** produit un rapport complet (appareils, notes, problèmes, corrections). Il s'ouvre dans le navigateur : faites **Ctrl+P** puis « Enregistrer au format PDF » pour le garder ou l'envoyer.

## Capture du trafic

![Capture en direct](images/11-capture-en-direct.jpg)

Pour les utilisateurs avancés : **Capture** enregistre pendant quelques secondes ou minutes le trafic des appareils du périmètre, puis l'analyse (sites visités, mots de passe envoyés en clair, signes de balayage). Les mots de passe ne sont jamais enregistrés. Windows demande l'autorisation administrateur.

# La carte des menaces

![Carte des menaces](images/12-carte.jpg)

La vue **Carte** montre sur un planisphère les pays des serveurs avec lesquels votre ordinateur communique. Une adresse connue comme malveillante apparaît en rouge. Le pays est calculé **sur votre ordinateur**, sans envoyer vos adresses sur Internet. **Mettre à jour** télécharge les listes publiques d'adresses malveillantes (quelques kilo-octets).

# L'intelligence réseau

![Intelligence réseau](images/13-intelligence.jpg)

Pendant la **première heure**, Nguba apprend comment vos programmes communiquent d'habitude. Ensuite, il vous prévient quand l'un d'eux **change de comportement** : contact avec une adresse malveillante, contact régulier d'un serveur (« balise », typique d'un logiciel espion), balayage de votre réseau, programme non signé lancé depuis Téléchargements, nom de domaine fabriqué au hasard, nouveau pays…

## Comprendre une anomalie

![Une anomalie expliquée](images/14-anomalie-expliquee.jpg)

Cliquez sur une anomalie. Elle est expliquée en quatre parties :

- **Ce qui se passe** ;
- **Pourquoi c'est suspect** ;
- **Explications sans danger possibles** (par exemple : un logiciel qui vérifie ses mises à jour) ;
- **Que faire**, étape par étape.

**Que faire ?** ouvre la fiche du programme, avec les actions possibles. Si c'est normal, cliquez sur **C'est normal** : vous ne serez plus prévenu pour ce cas, sauf s'il s'aggrave. **Vu** la retire de la liste « À examiner ».

## Riposter

![Riposte simulée avant application](images/15-riposte-simulee.jpg)

Les boutons **Bloquer** (suivi du nom du programme), **Bloquer l'adresse** et **Couper Internet** (le réseau local reste accessible), ainsi que **Isolement total** dans l'onglet **Riposte et isolement**, montrent d'abord **ce qui va se passer** (simulation), puis vous demandent de confirmer. Rien n'est changé sans votre accord. Pour revenir en arrière, utilisez **Fin de l'isolement** ou **Débloquer** dans l'onglet **Riposte et isolement**.

# Confidentialité

La vue **Confidentialité** a cinq onglets.

![Trafic par programme](images/16-confidentialite-trafic.jpg)

- **Trafic par programme** : combien chaque programme envoie et reçoit. Vous êtes prévenu quand un programme accède à Internet pour la première fois, ou quand il **envoie beaucoup de données** (fuite possible ; le seuil est réglable).
- **Démarrage** : les programmes lancés avec Windows, avec leur signature. Un interrupteur permet de **désactiver** un programme au démarrage (sans le désinstaller).

![Programmes au démarrage](images/17-demarrage.jpg)

- **Caméra et micro** : quels programmes ont utilisé la caméra ou le micro, et quand.

![Historique caméra et micro](images/18-camera-micro.jpg)

- **Logiciels non signés** : les programmes en cours d'exécution sans signature valide de leur éditeur (pas forcément dangereux, mais à connaître).
- **Pare-feu** : bloquer un programme pour qu'il ne puisse plus du tout communiquer, et le débloquer.

# Protection avancée

![Protection avancée](images/19-protection-avancee.jpg)

Cette vue regroupe ce qui arrête les attaques que personne ne connaît encore.

## Le coffre de documents et la récupération après rançongiciel

![Le coffre de documents](images/20-coffre.jpg)

Nguba garde une **copie de chaque version** de vos documents (dossiers Documents, Bureau, Images, Musique, Vidéos ; 5 versions par fichier ; 5 Go au total par défaut) dans un dossier que seuls Windows et les administrateurs peuvent ouvrir. La première copie se fait doucement en arrière-plan après l'activation de la protection.

Si un **rançongiciel** est détecté et arrêté, les fichiers qu'il a eu le temps de chiffrer sont **remis automatiquement** dans leur état d'avant l'attaque. Les copies chiffrées et les notes de rançon sont mises de côté dans le coffre.

Pour récupérer vous-même une ancienne version : onglet **Coffre**, cherchez le fichier, choisissez la version dans la liste, puis **Restaurer** (remplace le fichier) ou **Copie à côté** (garde les deux).

## La garde anti-exploit

Elle arrête les lancements typiques d'une attaque : un document Word ou PDF qui lance PowerShell, la suppression des sauvegardes de Windows, une commande cachée qui télécharge du code, le vol de mots de passe… Chaque intervention est listée avec une explication.

![Tester une commande](images/21-tester-commande.jpg)

**Tester une commande** : si un site ou un message vous demande de « copier-coller une commande » dans Windows, collez-la d'abord ici. Nguba vous dit ce qu'elle ferait, **sans l'exécuter**.

## Le score de risque

![Score de risque d'un programme](images/22-score-risque.jpg)

Chaque nouveau programme téléchargé reçoit un **score de 0 à 100**. Chaque point est expliqué (programme non signé, contenu compressé ou caché, fonctions inhabituelles…). Au-delà de 60, vous êtes prévenu. **Analyser un programme** calcule le score de n'importe quel fichier, sans le lancer. Nguba note aussi les bibliothèques (fichiers DLL) et, à son démarrage, tout ce qui se lance avec Windows.

Deux modèles d'apprentissage donnent aussi leur avis : ils comparent le programme à des millions d'autres, sains ou malveillants. Un score élevé n'est pas une preuve, mais une invitation à la prudence.

# Le Bouclier IA

![Le Bouclier IA](images/32-bouclier-ia.jpg)

Certaines attaques sont menées par des agents d'intelligence artificielle, qui essaient très vite beaucoup de commandes et de mots de passe. Cette vue montre comment Nguba s'en défend :

- **Attaques automatisées** : un programme qui enchaîne des commandes à un rythme de machine est repéré et arrêté.
- **Fichiers pièges** : de faux fichiers de mots de passe sont posés dans votre profil. Aucun programme honnête n'a de raison de les ouvrir : celui qui le fait déclenche une alerte.
- **Mots de passe essayés** : une adresse qui essaie des mots de passe en rafale est bloquée pendant 24 heures.
- **Posture adaptative** : pendant une attaque, Nguba devient plus sévère tout seul, puis revient à la normale.

Si vous utilisez vous-même une IA, l'onglet **Agents d'IA** montre :

- **une fiche par application** (Claude, ChatGPT, Cursor…) : ce qu'elle a envoyé et vers où, son accès à la caméra et au micro, sa version. Nguba voit les quantités, jamais le contenu ;
- **les réglages risqués, les outils et les compétences installés**. Une compétence qui contient un programme est à vérifier avant usage.

Si un agent d'IA efface un disque, un profil ou un dossier personnel entier, Nguba vous alerte. Il arrête la commande quand un disque ou un profil est visé. Des fichiers ont pu disparaître avant : cherchez leurs copies dans **Protection avancée › Coffre**.

L'onglet **Vérifier un fichier** cherche des consignes cachées dans un document ou un texte avant de le confier à une IA.

**Rapport comportemental** crée un document complet à imprimer ou à enregistrer en PDF : alertes, comportement de chaque application, appareils du réseau et recommandations.

# L'assistant vocal

![L'assistant vocal](images/33-assistant-vocal.jpg)

Il est **désactivé au départ**. Vous pouvez déjà lui écrire vos questions. Pour lui parler, activez-le dans **Réglages › Assistant vocal** : Nguba télécharge alors une fois le modèle qui transcrit la voix.

Dites « Nguba », puis votre question : « état de la protection », « explique la dernière alerte », « qui est connecté à Internet ? ». Dites « détails » pour en savoir plus.

- **Votre voix reste sur l'ordinateur** : elle n'est ni enregistrée, ni envoyée.
- **Les actions fortes attendent votre accord** : dites « confirme » ou cliquez.
- **Voix du propriétaire** : enregistrez votre voix pour être le seul à pouvoir tout demander. Une voix peut être imitée : pour affaiblir la protection, Windows demande quand même l'autorisation administrateur.
- **Micro toujours ouvert ?** Seulement si vous activez **Écouter le mot « Nguba »**. Sinon, l'assistant n'écoute qu'après un clic sur le micro.

# Les bases de signatures

![Les bases de signatures](images/34-bases-de-signatures.jpg)

Cette vue montre d'où viennent les règles qui reconnaissent les virus, leur licence, leur version et leur date. Elles se mettent à jour toutes seules, avec une vérification toutes les 6 heures. **Mettre à jour maintenant** force la mise à jour.

# Le journal

![Le journal](images/24-journal.jpg)

Le **Journal** liste tout ce qui s'est passé : menaces bloquées, analyses, mises à jour, alertes réseau, interventions de la protection avancée. Utile pour comprendre une notification que vous avez manquée.

- **Alertes de la protection** : chaque alerte, avec le bouton **Que faire ?**.
- **Arrêts et redémarrages** : pourquoi l'ordinateur ou Nguba s'est arrêté (mise à jour de Windows, coupure de courant, écran bleu…).
- **Historique des analyses** : toutes les analyses passées. On y arrive aussi par le bouton **Historique** de la page Analyse.

Dans chaque onglet, choisissez une période puis **Créer le rapport** pour obtenir un document à imprimer ou à enregistrer en PDF. Le rapport des alertes contient aussi l'**historique des analyses** : date, type, fichiers vérifiés, menaces, fichiers détectés et durée.

# Réglages

![Réglages](images/23-reglages.jpg)

- **Notifications** Windows : activer ou désactiver, et tester.
- **Lancer avec Windows** : l'icône près de l'horloge démarre avec l'ordinateur.
- **Rester actif quand la fenêtre est fermée** : les notifications continuent.
- **Assistant vocal** : activation, voix, micro et voix du propriétaire.
- **Thème** : trois thèmes au choix (aussi en bas du menu de gauche).
- **Envoyer mes activités** (seulement si vous l'avez accepté) : une fois par semaine, envoie au créateur de Nguba les alertes, celles que vous avez jugées fausses et les pannes, sans données personnelles, pour corriger les prochaines versions. Le rapport vous est montré en entier avant d'accepter ; décochez la case pour arrêter.
- **Mise à jour de l'application** : vérifie s'il existe une nouvelle version, la télécharge, contrôle sa signature, puis l'installe (autorisation administrateur). Si le téléchargement est interrompu, **Reprendre la mise à jour** le continue là où il s'était arrêté. Une version plus ancienne que celle installée est toujours refusée.
- Les réglages de la **protection avancée** sont dans l'onglet **Réglages** de cette vue : garde anti-exploit, niveau d'arrêt automatique, seuil du score de risque, taille du coffre, récupération automatique.

## Les trois thèmes

| Cobalt (par défaut) | Graphite et violet | Clair |
|---|---|---|
| ![](images/26-theme-cobalt.jpg) | ![](images/27-theme-graphite.jpg) | ![](images/28-theme-clair.jpg) |

# Questions fréquentes

**Le bouclier est orange ou rouge, que faire ?**
Lisez la phrase sous le bouclier : elle dit exactement quoi faire (par exemple « Activer la protection » ou « Mettre à jour les signatures »).

**Windows me demande souvent l'autorisation administrateur. Est-ce normal ?**
Oui, pour les actions qui changent la protection ou restaurent un fichier. La fenêtre affiche le nom du programme Nguba (`nguba.exe` ou `nguba-service.exe`). Répondez Oui seulement si vous venez de cliquer sur une action dans Nguba. Si la fenêtre affiche un autre programme, par exemple « Processeur de commandes Windows », répondez **Non**.

**Un fichier que je connais a été mis en quarantaine.**
Si vous êtes certain qu'il est sain, restaurez-le depuis la Quarantaine : il passe dans les **Fichiers autorisés**. En cas de doute, laissez-le en quarantaine et demandez conseil.

**J'ai créé un programme et Nguba le signale.**
Ouvrez **Que faire ?** sur l'alerte, puis **C'est mon programme**. À chaque nouvelle version de votre programme, il faudra l'autoriser de nouveau.

**Un virus revient après chaque suppression.**
Utilisez l'[analyse hors ligne](#analyse-hors-ligne-pour-un-virus-qui-revient).

**Est-ce que Nguba envoie mes données sur Internet ?**
Jamais vos fichiers. Au départ, Nguba n'envoie aucun rapport : il télécharge ses mises à jour et des listes publiques. La recherche de failles envoie seulement le nom et la version des logiciels trouvés. Si vous acceptez d'envoyer vos activités, un rapport sans données personnelles part une fois par semaine ; le premier vous est montré avant. Voir la [politique de confidentialité](confidentialite.md).

**Puis-je garder Microsoft Defender ?**
Oui, gardez-le actif. Nguba est jeune et aucun antivirus n'arrête tout : les deux se complètent.

**Nguba peut-il manquer un virus ?**
Oui. L'analyse a lieu juste après l'arrivée d'un fichier, et un virus tout récent peut lui échapper. Gardez des copies de vos documents importants sur un disque débranché.

**Une notification parle d'un « nouvel appareil sur le réseau ».**
Ouvrez Réseau > Appareils connus. Si vous reconnaissez l'appareil, marquez-le comme fiable. Sinon, changez le mot de passe Wi-Fi de votre box.

**Comment désinstaller ?**
Version installée : Paramètres Windows > Applications > Nguba > Désinstaller. Version portable : cliquez sur **Désactiver** sur l'accueil (cela retire le service), quittez l'application depuis l'icône près de l'horloge, puis supprimez le dossier.

# Assistance et crédits

Une question, une alerte qui semble fausse ? Écrivez-nous depuis la [page web de Nguba](https://umutum-lab.github.io/NGUBA/#contact). N'envoyez jamais de mot de passe ni de code de banque.

Nguba est créé par **METSIEM Éric Gabriel**, distribué sous licence Apache 2.0. L'écran **À propos** (menu de gauche) indique la version, la licence et les composants tiers.

![À propos](images/25-a-propos.jpg)

Composants et données tiers : moteur YARA-X (VirusTotal, BSD-3-Clause), règles YARA de ReversingLabs (MIT), règles communautaires YARA Forge (licences de chaque auteur), données d'apprentissage EMBER2024 (Apache 2.0) et SOREL-20M (Sophos-ReversingLabs, utilisé avec l'autorisation écrite de Sophos Limited ; Sophos est une marque déposée de Sophos Limited), géolocalisation IP by DB-IP (CC BY 4.0), fond de carte Natural Earth (domaine public), liste Feodo Tracker d'abuse.ch (CC0), données de vulnérabilités du NVD (ce produit utilise l'API du NVD mais n'est ni approuvé ni certifié par le NVD) et catalogue KEV de la CISA.
