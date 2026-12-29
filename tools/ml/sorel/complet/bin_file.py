# Convertit un fichier .x (float32, 2381 valeurs par ligne) en classes uint8.
import sys
import numpy as np
sys.path.insert(0, __import__("os").path.dirname(__file__))
from bins import binarize
from convert import load_cuts
D = 2381
src, dst, cutsp = sys.argv[1:4]
cuts = load_cuts(cutsp)
n = np.fromfile(src[:-2] + ".y", dtype=np.int8).shape[0]
x = np.memmap(src, dtype=np.float32, mode="r", shape=(n, D))
with open(dst, "wb") as f:
    for i in range(0, n, 20000):
        f.write(binarize(np.asarray(x[i:i + 20000]), cuts).tobytes())
print("lignes", n)
