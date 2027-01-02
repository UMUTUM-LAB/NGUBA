---
title: "Nguba pour téléphone : mode d'emploi"
subtitle: "Version 2.1.1 pour Android"
author: "METSIEM Éric Gabriel"
lang: fr
---

# Bienvenue

Nguba surveille votre téléphone Android et vous prévient quand quelque chose cloche : application dangereuse, message d'arnaque, faux site, logiciel espion. Tout se passe sur le téléphone, sans compte ni publicité. Pour l'ordinateur, voyez le [mode d'emploi Windows](manuel-utilisateur.md).

> **Les images de ce guide** montrent l'application remplie avec des exemples inventés. Sur votre téléphone, vous verrez vos propres informations. Les noms des réglages d'Android changent un peu d'une marque à l'autre.

## Ce qu'il vous faut

- Un téléphone ou une tablette sous **Android 8 ou plus récent**.
- **Android 10 ou plus récent** pour filtrer les appels, couper une application d'Internet et ouvrir Nguba avec l'empreinte.

# Installer Nguba

1. Sur le téléphone, ouvrez la [page web de Nguba](https://umutum-lab.github.io/NGUBA/#telecharger) et touchez **Nguba pour Android**.
2. Ouvrez le fichier téléchargé.
3. Android demande d'autoriser l'installation depuis votre navigateur. Acceptez, revenez en arrière, puis touchez **Installer**.
4. Après l'installation, retirez cette autorisation au navigateur : elle servirait aussi à une mauvaise application.

« Application non installée » sur un ancien téléphone ? Prenez la **version 32 bits**, proposée sur la même page.

> N'installez jamais une copie de Nguba reçue par WhatsApp ou par SMS. Elle peut avoir été modifiée.

## La visite guidée

![La visite guidée à la première ouverture](images/android/visite.jpg)

À la première ouverture, Nguba vous fait choisir la langue (français ou anglais), la taille du texte et l'accueil : **Complet**, ou **Simple, gros boutons**. Elle demande ensuite deux autorisations :

- **Notifications**, pour vous prévenir d'un danger ;
- **Accès aux fichiers**, pour vérifier ce que vous recevez et téléchargez.

Vous pouvez refuser : Nguba marchera, mais verra moins de choses. Les autres fonctions demandent leur autorisation seulement quand vous les activez.

## Si Android refuse une autorisation

Depuis Android 13, le téléphone bloque certains droits des applications installées hors du Play Store. Pour débloquer Nguba :

1. Essayez une première fois d'accorder le droit : Android affiche un refus. C'est nécessaire.
2. Ouvrez la fiche de l'application dans les réglages du téléphone.
3. Touchez les trois points en haut à droite, puis **Autoriser les paramètres restreints**.
4. Revenez dans Nguba et accordez le droit.

Ne faites cela que pour une application dont vous connaissez l'origine.

# Se repérer dans Nguba

![L'accueil](images/android/accueil.jpg)

En bas de l'écran, quatre onglets :

| Onglet | Ce qu'il contient |
|---|---|
| **Accueil** | L'état du téléphone, le bouton **Analyser maintenant** et vos raccourcis |
| **Vérifier** | Un message, un QR code, un fichier, vos applications, les réglages du téléphone, les analyses passées |
| **Protection** | Les cinq protections, chacune avec son interrupteur |
| **Coffre** | Mots de passe, photos et documents, sauvegarde |

En haut des quatre onglets, le bouton **Urgence** et, à côté, l'icône des **Réglages**.

## Le bouclier

![Les cinq protections](images/android/protection.jpg)

Le bouclier a cinq parties, une par protection : **Applications et fichiers**, **Internet**, **Appels et SMS**, **Vie privée**, **Vol et perte**. Une partie colorée est en marche, une partie grise est arrêtée. Au centre, une coche veut dire qu'aucune menace n'a été trouvée.

Dans l'onglet **Protection**, touchez le nom d'une protection pour la régler, ou son interrupteur pour l'arrêter et la remettre. Vos réglages sont gardés.

# Analyser le téléphone

Sur l'accueil, touchez **Analyser maintenant** : c'est l'analyse rapide. Pour vérifier aussi tout le stockage, ouvrez **Vérifier**, puis touchez **Tout analyser**.

Une application à retirer s'affiche en rouge sur l'accueil : touchez **Voir quoi faire**. **À faire quand vous avez le temps** liste des conseils, sans danger immédiat.

Nguba vérifie aussi chaque nouvelle application dès son arrivée, ainsi que les fichiers téléchargés ou reçus par WhatsApp, Telegram ou Bluetooth. Une analyse complète peut se faire la nuit, quand le téléphone est en charge. Les gros fichiers sont vérifiés aussi : ceux qui peuvent lancer quelque chose sont lus en entier (jusqu'à 8 Go), les vidéos ont un contrôle rapide du début et de la fin. **Dernière analyse** dit combien.

## Comprendre la note d'une application

![La fiche d'une application suspecte](images/android/application.jpg)

Touchez une application pour voir sa note et les raisons.

| Mention | Ce que cela veut dire | Que faire |
|---|---|---|
| **À surveiller** | L'application a des droits qui serviraient aussi à un voleur. Ce n'est pas forcément un virus | Lisez les raisons. Si vous la connaissez, touchez **Je la connais** |
| **Suspecte** | Plusieurs indices inquiétants | Désinstallez-la si vous ne savez pas d'où elle vient |
| **Dangereuse** | Elle correspond à une menace connue | Désinstallez-la, puis changez vos mots de passe importants depuis un autre appareil |

## Vérifier une APK avant de l'installer

![Le contrôle d'une APK avant son installation](images/android/apk.jpg)

Une application reçue sous forme de fichier APK est un moyen courant de poser un virus. Ouvrez le fichier avec Nguba, ou touchez **Vérifier**, puis **Un fichier ou une application**. Nguba montre sa note, ce qu'elle pourra demander, et si elle imite une application déjà installée.

# Reconnaître une arnaque

![Vérifier un message](images/android/message.jpg)

1. Dans vos SMS, WhatsApp ou votre navigateur, choisissez **Partager**, puis **Nguba**.
2. Ou copiez le message, puis touchez **Vérifier un message** sur l'accueil.
3. Lisez les raisons données avant de répondre ou d'ouvrir un lien.

Le message n'est ni ouvert, ni envoyé, ni gardé.

> Nguba ne dit jamais qu'un message est sûr, seulement qu'elle n'a rien trouvé. Votre code secret ne se donne à personne, même à quelqu'un qui dit travailler pour votre banque ou votre opérateur.

**QR code** : Nguba montre où mène un code avant de l'ouvrir. Des escrocs collent leurs codes par-dessus les vrais.

# Protéger vos comptes

![Mes comptes](images/android/comptes.jpg)

**Mes comptes** (onglet **Protection**, **Vie privée**) liste les applications capables de lire votre écran, vos SMS ou vos notifications, donc vos codes de banque. **Retirer** ouvre le bon réglage d'Android. Nguba peut aussi vous prévenir quand votre banque s'ouvre près d'une application douteuse.

## Suis-je sur écoute ?

![Suis-je sur écoute ?](images/android/ecoute.jpg)

Dans **Vérifier**, touchez **Suis-je sur écoute ?** Nguba cherche les logiciels espions connus, les utilisations cachées du micro et de la caméra, et les réglages dangereux. L'écran donne aussi les codes à composer pour vérifier si vos appels sont renvoyés.

> **Votre sécurité d'abord.** Un logiciel espion est souvent installé par un proche. Si vous craignez cette personne, ne supprimez rien tout de suite : demandez conseil à une association d'aide aux victimes, depuis un autre téléphone.

Une écoute faite chez l'opérateur ou un espion très avancé ne se voient pas depuis un téléphone. Aucune application ne le peut.

# Le réseau

![La protection réseau](images/android/reseau.jpg)

Dans l'onglet **Protection**, allumez **Internet** pour bloquer les serveurs connus d'espions, de virus et d'arnaques, et voir quelle application contacte quel serveur.

- Android affiche une demande de connexion **VPN** et une clé en haut de l'écran. Ce VPN reste dans le téléphone : vos connexions ne passent par aucun serveur à nous. Un seul VPN peut marcher à la fois.
- **Bloquer les publicités et les traqueurs** est facultatif. Certains sites peuvent alors moins bien marcher.
- **Un site ne s'ouvre plus ?** Touchez le serveur bloqué, puis **Rouvrir ce site**.
- **Couper une application d'Internet** : touchez-la et choisissez l'accès voulu. Une application déjà connectée peut passer encore un moment.

Nguba teste aussi votre Wi-Fi pour savoir si quelqu'un détourne vos connexions.

**Wi-Fi piégé** : si la protection **Internet** est allumée, Nguba coupe Internet dès que deux tests de suite montrent un piège. Les appels et les SMS marchent toujours. Touchez **Changer de Wi-Fi** ou passez aux données mobiles : Internet revient tout seul. Au travail ou à l'école, ce contrôle peut être voulu : demandez, puis touchez **Rester sur ce Wi-Fi**.

**Habitudes des applications** : après quelques jours, Nguba connaît les sites habituels de chaque application. Elle vous prévient si l'une d'elles se connecte à intervalles réguliers, sans être à l'écran, et qu'un autre signe est inquiétant. Tout reste dans le téléphone. Ces deux protections se désactivent dans **Protection**, **Internet**.

# En cas de problème

## Urgence

![Le bouton Urgence](images/android/urgence.jpg)

Touchez **Urgence**, en haut de l'écran, puis dites ce qui se passe :

- **Je suis en danger** : prévenir vos proches par SMS ;
- **Mon téléphone agit tout seul** : couper Internet, tout analyser, puis suivre les étapes. Les appels et les SMS marchent toujours ;
- **J'ai donné un code ou de l'argent** : quoi faire, dans l'ordre ;
- **On me prend mon téléphone** : faire sonner la sirène, même en silencieux.

Si de l'argent est en jeu, appelez **tout de suite** votre banque ou votre opérateur, au numéro écrit sur votre carte ou votre contrat.

## SOS

![Préparer un SOS](images/android/sos.jpg)

**SOS** (dans **Urgence**, **Je suis en danger**) envoie un SMS aux proches que vous avez choisis (cinq au plus), avec votre position si vous l'avez accepté. Préparez-le maintenant : le jour où il faut s'en servir, il est trop tard pour choisir les numéros.

Les SMS partent avec votre crédit et demandent du réseau mobile. En danger immédiat, appelez d'abord les secours.

## Alarme antivol

![L'alarme antivol](images/android/alarme.jpg)

Au café ou en charge, ouvrez **Protection**, **Vol et perte**, **Alarme antivol**, touchez **Activer l'alarme** et posez le téléphone. S'il est déplacé ou débranché, une sirène sonne. Vous avez 5 secondes pour le déverrouiller quand vous le reprenez. **Photo du voleur** prend trois photos avec la caméra avant ; elles restent dans Nguba.

Gardez un code sur le téléphone : sans lui, le voleur peut arrêter l'alarme.

## Téléphone perdu ou volé

![Les ordres par SMS secret](images/android/sms.jpg)

Dans **Protection**, **Vol et perte**, **Ordres par SMS secret**, installez le module **Nguba SMS**. Il est à part pour que Nguba elle-même n'ait pas le droit de lire vos SMS, et il n'a pas accès à Internet. Il fait deux choses :

- il **vérifie chaque SMS** à son arrivée et vous alerte s'il est suspect ;
- il obéit à votre **mot secret** (au moins 8 caractères, avec des lettres et des chiffres), envoyé par SMS depuis un autre téléphone.

| SMS envoyé | Ce que fait le téléphone |
|---|---|
| mot secret + `alarme` | Sonne au maximum, même en silencieux |
| mot secret + `position` | Répond avec sa position sur une carte |
| mot secret + `stop` | Arrête la sirène |

Ne donnez ce mot qu'à un proche de confiance. Ces ordres ne marchent plus si le téléphone est éteint ou sans carte SIM. Gardez aussi le service de Google : `google.com/android/find`.

# Les appels

![Le filtrage des appels](images/android/appels.jpg)

Dans **Protection**, **Appels et SMS**, **Filtrer les appels** (Android 10 ou plus récent), refusez les numéros masqués, ceux d'un autre pays, un numéro précis ou un préfixe. Vos contacts passent toujours, et les numéros courts comme les secours aussi.

**Tous les inconnus** refuse aussi un livreur ou un hôpital absent de vos contacts : utilisez-le avec prudence.

# Vos secrets

## Mots de passe

![Le gestionnaire de mots de passe](images/android/mots.jpg)

Dans l'onglet **Coffre**, Nguba garde vos mots de passe chiffrés, en crée de solides et les écrit à votre place, avec votre accord. Vous ne retenez qu'un mot de passe principal. **Faibles** et **Réutilisés** montrent ceux à changer.

## Coffre

![Le coffre](images/android/coffre.jpg)

**Photos et documents**, dans le même onglet, chiffre vos photos et vos documents. Il se referme une minute après avoir quitté Nguba.

> **Un mot de passe oublié est perdu.** Personne ne peut ouvrir le coffre ou les mots de passe à votre place, ni nous, ni un réparateur. Notez-le sur un papier rangé chez vous.

## Sauvegarde et nouveau téléphone

1. Dans l'onglet **Coffre**, ouvrez **Sauvegarde** et enregistrez le fichier hors du téléphone : clé USB, ordinateur ou Google Drive. Il est déjà chiffré.
2. Sur le nouveau téléphone, touchez **Reprendre une sauvegarde**.

Avant de désinstaller Nguba, sortez vos fichiers du coffre ou faites une sauvegarde.

## Verrou de Nguba

![Créer le verrou](images/android/verrou.jpg)

Dans **Réglages**, touchez **Verrou de Nguba** et choisissez un code d'au moins 6 caractères. La surveillance continue quand Nguba est verrouillée, et **Urgence** et **SOS** restent accessibles.

**Code oublié ?** Le verrou peut être enlevé 24 heures après la demande, avec le code du téléphone.

# L'état du téléphone

![Le bilan du téléphone](images/android/bilan.jpg)

Dans **Vérifier**, **Réglages du téléphone** note vos réglages de sécurité : verrouillage de l'écran, mises à jour, débogage. Touchez un point à corriger pour suivre la marche à suivre.

# Sécurité maximale

En bas de l'onglet **Protection**, **Sécurité maximale** active tout d'un coup. La batterie se vide un peu plus vite. Vos réglages d'avant reviennent quand vous l'arrêtez.

# Réglages et mises à jour

![Les réglages](images/android/reglages.jpg)

Touchez l'icône à côté d'**Urgence**.

- **Couleurs** : Cobalt, Graphite, Clair, Contraste, ou comme le téléphone.
- **Texte et langue**, **Affichage simple** et **Personnaliser l'accueil** : pour une lecture plus facile.
- **Autorisations** : ce que vous avez accordé à Nguba, et ce qui manque.
- **Analyses et batterie** : l'analyse de nuit, et le droit de fonctionner sans restriction si le téléphone coupe Nguba.
- **Diagnostic** (dans **Vie privée et à propos**) : vérifie que Nguba marche bien et prépare un rapport sans données personnelles pour demander de l'aide.

## Mettre Nguba à jour

![Une nouvelle version prête à installer](images/android/version.jpg)

Les listes de menaces se mettent à jour toutes seules, une fois par jour. Depuis la version 1.3.0, Nguba cherche aussi ses propres nouvelles versions :

1. **Par Wi-Fi**, elle télécharge la nouvelle version et vous prévient. Avec un forfait limité, elle attend que vous touchiez **Télécharger**.
2. Sur l'accueil, touchez **Installer**, puis confirmez dans Android. La première fois, Android peut demander d'autoriser Nguba à installer des applications.

Vos réglages, votre coffre et vos mots de passe restent. Un téléchargement coupé reprend où il en était. Pour chercher tout de suite, ouvrez **Réglages**, **Mises à jour**, puis touchez **Chercher une nouvelle version**.

**Vous avez encore la 1.1.0 ou une version plus ancienne ?** Téléchargez une dernière fois la nouvelle version sur la [page web](https://umutum-lab.github.io/NGUBA/#telecharger) et installez-la par-dessus l'ancienne, sans désinstaller.

# Questions fréquentes

**Faut-il garder Google Play Protect ?**
Oui. Les deux ne se gênent pas, et chacun peut voir ce que l'autre manque.

**Nguba use-t-elle la batterie ?**
Peu. Les grosses analyses se font la nuit, téléphone en charge, et les relevés s'espacent sous 20 % de batterie.

**Une application refuse de se désinstaller.**
Elle a peut-être le droit d'administrer le téléphone. Retirez-lui ce droit dans **Mes comptes**, puis recommencez. En dernier recours, redémarrez en mode sans échec : les applications ajoutées n'y démarrent pas.

**Mon compte WhatsApp a été volé.**
Réinstallez WhatsApp et inscrivez-vous de nouveau avec votre numéro : le voleur est déconnecté. Activez ensuite la vérification en deux étapes et prévenez vos contacts.

**Mon téléphone a été volé.**
Envoyez votre mot secret suivi de `position` depuis un autre téléphone, ou ouvrez `google.com/android/find`. Demandez à votre opérateur de bloquer la carte SIM, et portez plainte avec le numéro IMEI écrit sur la boîte.

**Nguba peut-elle manquer un virus ?**
Oui. Une arnaque ou un virus tout récent peut lui échapper, et son taux de détection sur Android n'a pas encore été mesuré à grande échelle. Gardez votre prudence.

**Qu'est-ce qui sort du téléphone ?**
Ni vos applications, ni vos fichiers, ni vos messages. Nguba se connecte à GitHub pour ses listes et ses nouvelles versions, et à GitHub et Google pour tester votre réseau. Voir le [texte de confidentialité](android/CONFIDENTIALITE.md).

# Assistance

L'**Aide**, dans **Réglages**, contient une recherche, les mots difficiles et les marches à suivre. Une question, une alerte qui semble fausse ? Écrivez-nous depuis la [page web de Nguba](https://umutum-lab.github.io/NGUBA/#contact). N'envoyez jamais de mot de passe ni de code de banque.
