# SOREL-20M en totalité (modèle du 29/12/2026)

Aucune donnée ni aucun modèle SOREL ici : seulement nos scripts. Les vecteurs sont lus
dans la base publique de Sophos (`ember_features/data.mdb` sur S3) au fil de l'eau.

1. `sorel_complet.py index` puis `lots 0,1,...,9` : les 12,7 millions de vecteurs
   d'apprentissage rangés en 10 lots de classes uint8 (`bins.py`, 255 classes au plus).
2. `train_cycles.py` (sous `relance.sh` / `relance2.sh`) : entraînement par étapes,
   un lot à la fois, chaque étape partant du score du modèle précédent ; arrêt quand
   l'erreur de validation ne baisse plus, modèle coupé à sa meilleure étape.
3. `convert.py` : traduction exacte du modèle sur classes en modèle sur valeurs réelles.
4. `sorel_complet.py score` puis `metrics.py` : validation et test officiels en entier.
