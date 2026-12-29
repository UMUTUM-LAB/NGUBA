"""Bornes 255 classes sur l'échantillon (1 ligne sur 20 de chaque archive d'apprentissage)."""
import sys, glob, numpy as np
sys.path.insert(0, "/home/user/cubic-defender/tools/ml/sorel/complet")
from bins import cuts_for
D = 2470
xs = [np.fromfile(p, dtype=np.float32).reshape(-1, D) for p in sorted(glob.glob(sys.argv[1] + "/*.x"))]
s = np.concatenate(xs); print("échantillon", len(s))
if len(s) > 300000:
    s = s[np.sort(np.random.default_rng(7).choice(len(s), 300000, replace=False))]
cuts = [cuts_for(s[:, j]) for j in range(D)]
np.savez_compressed(sys.argv[2], **{str(j): c for j, c in enumerate(cuts)})
nb = np.array([len(c) + 1 for c in cuts])
print("classes : médiane", int(np.median(nb)), "max", nb.max(), "constantes", int((nb == 1).sum()))
