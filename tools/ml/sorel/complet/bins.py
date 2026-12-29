# Bornes de quantification (255 classes au plus par caractéristique), calculées sur
# 300 000 vecteurs SOREL d'apprentissage. bin(x) = nombre de bornes < x, donc
# « bin <= k » équivaut exactement à « x <= borne[k] » : un modèle entraîné sur les
# classes se traduit sans perte en modèle sur les valeurs (voir convert.py).
import sys
import numpy as np

D = 2381
MAXB = 255


def cuts_for(col):
    u = np.unique(col)
    if len(u) <= MAXB:
        c = (u[:-1].astype(np.float64) + u[1:]) / 2
    else:
        q = np.quantile(col.astype(np.float64), np.linspace(0, 1, MAXB + 1)[1:-1], method="lower")
        u2 = np.unique(q)
        # milieu entre la valeur du quantile et la valeur distincte suivante
        nxt = u[np.minimum(np.searchsorted(u, u2, side="right"), len(u) - 1)]
        c = np.unique((u2 + nxt.astype(np.float64)) / 2)
        c = c[c < u[-1]]
    return c[: MAXB - 1]


def binarize(x, cuts):
    out = np.empty(x.shape, dtype=np.uint8)
    for j in range(x.shape[1]):
        out[:, j] = np.searchsorted(cuts[j], x[:, j], side="left")
    return out


if __name__ == "__main__":
    src, out = sys.argv[1], sys.argv[2]
    n = np.fromfile(src.replace(".x", ".y"), dtype=np.int8).shape[0]
    x = np.memmap(src, dtype=np.float32, mode="r", shape=(n, D))
    idx = np.sort(np.random.default_rng(7).choice(n, 300000, replace=False))
    s = np.asarray(x[idx])
    cuts = [cuts_for(s[:, j]) for j in range(D)]
    np.savez_compressed(out, **{str(j): c for j, c in enumerate(cuts)})
    nb = np.array([len(c) + 1 for c in cuts])
    print("classes par caractéristique : min", nb.min(), "médiane", int(np.median(nb)), "max", nb.max(), "constantes", int((nb == 1).sum()))
