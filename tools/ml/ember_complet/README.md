# EMBER2024 en totalité, doublons retirés (modèle du 29/12/2026)

Chaque ligne figure deux fois dans les archives publiques d'EMBER2024 (apprentissage et test).

1. `cuts.py` : bornes de 255 classes au plus, sur 1 ligne sur 20 de chaque archive
   d'apprentissage (`nguba-ml-tool vectorize ... --every 20`).
2. `passe.sh` : vectorisation complète avec le code Rust de Nguba, rangée en classes uint8
   au fil de l'eau (`binner.py`, tube nommé : aucun fichier de valeurs réelles sur disque).
3. `train_ember.py` : LightGBM d'un seul tenant sur toutes les lignes uniques (première
   occurrence par SHA-256), 40 000 mises de côté pour l'arrêt anticipé.
4. `../sorel/complet/convert.py` puis `stream_score.py` (modèle précédent) et
   `eval_ember.py` : test complet sans doublons, seuils sur les sains de test.
