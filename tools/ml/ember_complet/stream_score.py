"""Note au fil de l'eau des vecteurs float32 (tube) avec un modèle LightGBM ; garde les probabilités."""
import sys, numpy as np, lightgbm as lgb
D = 2470
src, model, out = sys.argv[1:4]
b = lgb.Booster(model_file=model); ps = []
with open(src, "rb") as f:
    while True:
        buf = f.read(D * 4 * 8192)
        if not buf:
            break
        while len(buf) % (D * 4):
            more = f.read(D * 4 - len(buf) % (D * 4))
            if not more:
                raise SystemExit("ligne incomplète")
            buf += more
        ps.append(b.predict(np.frombuffer(buf, dtype=np.float32).reshape(-1, D), num_threads=1))
p = np.concatenate(ps); np.save(out, p); print("notés", len(p))
