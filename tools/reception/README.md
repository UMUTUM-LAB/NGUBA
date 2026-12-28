# Boîte de réception des activités

Petit programme à installer dans **votre** compte Cloudflare. Il reçoit les rapports que les utilisateurs de Nguba ont accepté d'envoyer, et vous seul pouvez les lire.

[![Installer sur Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/UMUTUM-LAB/NGUBA/tree/main/tools/reception)

## Installer

1. Cliquez sur le bouton, puis reliez votre compte GitHub quand Cloudflare le demande : il crée une copie de ce dossier dans un nouveau dépôt.
2. Dans `CODE_LECTURE`, mettez un code secret d'au moins 20 caractères. Gardez-le dans un gestionnaire de mots de passe et ne le donnez à personne.
3. Validez. À la fin, Cloudflare affiche l'adresse de la boîte, du type `https://nguba-reception.<votre-nom>.workers.dev`.

Cette adresse se met dans `RECEIVER` (`crates/nguba-activity/src/send.rs`). Elle n'est pas secrète, le code de lecture l'est.

## Lire les rapports

Ouvrez l'adresse, entrez le code : les alertes les plus fréquentes, celles que les utilisateurs ont jugées fausses et les pannes s'affichent. « Télécharger tous les rapports » donne un fichier JSON.

## Ce qui est gardé

- Le rapport et le jour de réception, 12 mois au plus (effacement chaque nuit).
- Pas l'adresse IP : elle sert seulement à refuser plus de 10 envois par minute.
- Un rapport qui contient un champ inconnu est refusé. Pour ajouter une donnée : `report.rs`, `CONTENT_VERSION` (Nguba redemande alors l'accord), `src/rapport.js`, puis la politique de confidentialité.

## Essais

```
npm install
npm test
```
