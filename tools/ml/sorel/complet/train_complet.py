# Entraînement LightGBM sur les lots quantifiés (classes uint8) de SOREL-20M.
# Usage : train_complet.py SORTIE LOTS(0,1,..) [--arbres N] [--feuilles N] [--garder FICHIER_INDICES]
# Les colonnes non gardées sont mises à 0 : LightGBM les écarte (aucune mémoire),
# et les numéros de caractéristiques du modèle restent ceux d'EMBER v2.
import sys, os, json, time, argparse, resource
import numpy as np
import lightgbm as lgb
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from convert import convert, load_cuts

D = 2381
W = os.environ.get("SOREL_WORK", "/data/sorel")
ap = argparse.ArgumentParser()
ap.add_argument("out")
ap.add_argument("lots")
ap.add_argument("--arbres", type=int, default=4000)
ap.add_argument("--feuilles", type=int, default=64)
ap.add_argument("--garder")
ap.add_argument("--lr", type=float, default=0.1)
a = ap.parse_args()
T0 = time.time()


def rss():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024


lots = [int(v) for v in a.lots.split(",")]
xs, ys = [], []
for k in lots:
    y = np.fromfile(f"{W}/lot{k}.y", dtype=np.int8)
    xs.append(np.memmap(f"{W}/lot{k}.b", dtype=np.uint8, mode="r", shape=(len(y), D)))
    ys.append(y)
y = np.concatenate(ys).astype(np.float32)
off = np.cumsum([0] + [len(v) for v in ys])
keep = np.ones(D, bool)
if a.garder:
    keep[:] = False
    keep[np.loadtxt(a.garder, dtype=int)] = True
print("lots", lots, "lignes", len(y), "malveillants", int(y.sum()), "colonnes gardées", int(keep.sum()), flush=True)


class Seq(lgb.Sequence):
    batch_size = 16384

    def __getitem__(self, i):
        if isinstance(i, slice):
            idx = np.arange(*i.indices(len(y)))
        else:
            idx = np.atleast_1d(i)
        out = np.empty((len(idx), D), np.float64)
        for j in range(len(xs)):
            m = (idx >= off[j]) & (idx < off[j + 1])
            if m.any():
                out[m] = xs[j][idx[m] - off[j]]
        out[:, ~keep] = 0
        return out if not np.isscalar(i) else out[0]

    def __len__(self):
        return len(y)


yv = np.fromfile(f"{W}/sorel_valid.y", dtype=np.int8)
xv = np.fromfile(f"{W}/valid.b", dtype=np.uint8).reshape(-1, D)
pick = np.sort(np.random.default_rng(42).choice(len(yv), 40000, replace=False))
es_x = xv[pick].astype(np.float32)
es_x[:, ~keep] = 0
es_y = yv[pick].astype(np.float32)

dp = {"max_bin": 255, "verbose": -1, "force_col_wise": True, "bin_construct_sample_cnt": 200000}
dtrain = lgb.Dataset([Seq()], label=y, params=dp, free_raw_data=True)
dtrain.construct()
print("jeu construit en", int(time.time() - T0), "s, mémoire max", rss(), "Mo", flush=True)
dval = lgb.Dataset(es_x, label=es_y, reference=dtrain)


def ckpt(env):
    if env.iteration % 50 == 0:
        print("arbre", env.iteration, "t", int(time.time() - T0), "s, mémoire", rss(), "Mo", flush=True)
    if env.iteration % 200 == 199:
        env.model.save_model(a.out + ".ckpt.txt")


params = dict(objective="binary", learning_rate=a.lr, num_leaves=a.feuilles, min_data_in_leaf=100,
              feature_fraction=0.4, bagging_fraction=0.5, bagging_freq=1, max_bin=255,
              num_threads=4, force_col_wise=True, verbose=-1, metric=["auc", "binary_logloss"], seed=42)
bst = lgb.train(params, dtrain, a.arbres, valid_sets=[dval], valid_names=["es"],
                callbacks=[lgb.log_evaluation(50), lgb.early_stopping(100), ckpt])
bst.save_model(a.out + ".classes.txt", num_iteration=bst.best_iteration)
convert(a.out + ".classes.txt", a.out + ".txt", load_cuts(f"{W}/cuts.npz"))
info = {"lots": lots, "lignes": int(len(y)), "malveillants": int(y.sum()), "arbres": bst.best_iteration,
        "feuilles": a.feuilles, "lr": a.lr, "colonnes": int(keep.sum()), "duree_s": int(time.time() - T0),
        "memoire_max_mo": rss(), "es_auc": bst.best_score["es"]["auc"]}
json.dump(info, open(a.out + ".info.json", "w"), indent=1)
print(json.dumps(info), flush=True)
