"""Chiffres validation/test complets : AUC, détection à 1 %, 0,1 %, 0,01 % de faux positifs
(seuils pris sur les sains du même jeu) + détection aux seuils du modèle actuel."""
import sys, json, numpy as np
from sklearn.metrics import roc_auc_score
z = np.load(sys.argv[1]); models = [k for k in z.files if k not in ("ids", "split", "mal")]
out = {}
for sp, name in ((1, "validation"), (2, "test")):
    m = z["split"] == sp; y = z["mal"][m]
    out[name] = {"programmes": int(m.sum()), "malveillants": int(y.sum())}
    for k in models:
        p = z[k][m]; ben = np.sort(p[y == 0]); r = {"auc": float(roc_auc_score(y, p))}
        for fpr in (0.01, 0.001, 0.0001):
            t = ben[int(np.ceil(len(ben) * (1 - fpr))) - 1]
            r[f"detection@{fpr}"] = float((p[y == 1] > t).mean()); r[f"seuil@{fpr}"] = float(t)
        out[name][k] = r
json.dump(out, open(sys.argv[2], "w"), indent=1); print(json.dumps(out, indent=1))
