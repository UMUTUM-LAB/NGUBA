"""Lit des vecteurs float32 (DIM valeurs par ligne) sur un tube et écrit les classes uint8.
Usage : binner.py tube sortie.b cuts.npz"""
import sys, numpy as np
sys.path.insert(0, "/home/user/cubic-defender/tools/ml/sorel/complet")
from bins import binarize
D = 2470
src, dst, cf = sys.argv[1:4]
z = np.load(cf); cuts = [z[str(j)] for j in range(D)]
n = 0
with open(src, "rb") as f, open(dst, "wb") as o:
    while True:
        buf = f.read(D * 4 * 4096)
        if not buf:
            break
        while len(buf) % (D * 4):
            more = f.read(D * 4 - len(buf) % (D * 4))
            if not more:
                raise SystemExit("ligne incomplète")
            buf += more
        x = np.frombuffer(buf, dtype=np.float32).reshape(-1, D)
        binarize(x, cuts).tofile(o); n += len(x)
print("lignes", n)
