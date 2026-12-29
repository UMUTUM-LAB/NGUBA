# Traduit un modèle LightGBM entraîné sur les classes (bins.py) en modèle sur les
# valeurs réelles : chaque seuil t sur la caractéristique j devient borne_j[floor(t)].
import sys, math
import numpy as np


def load_cuts(path):
    z = np.load(path)
    return [z[str(j)] for j in range(len(z.files))]


def convert(src, dst, cuts):
    out = []
    feats = None
    for line in open(src):
        if line.startswith("tree_sizes="):
            continue  # les tailles en octets changent avec les seuils : LightGBM s'en passe
        if line.startswith("split_feature="):
            feats = [int(v) for v in line.strip().split("=", 1)[1].split()]
        elif line.startswith("threshold=") and feats is not None:
            ths = [float(v) for v in line.strip().split("=", 1)[1].split()]
            new = []
            for f, t in zip(feats, ths):
                k = int(math.floor(t + 1e-9))
                c = cuts[f]
                new.append(repr(float(c[k])) if k < len(c) else "1e+300")
            line = "threshold=" + " ".join(new) + "\n"
            feats = None
        out.append(line)
    open(dst, "w").writelines(out)


if __name__ == "__main__":
    convert(sys.argv[1], sys.argv[2], load_cuts(sys.argv[3]))
