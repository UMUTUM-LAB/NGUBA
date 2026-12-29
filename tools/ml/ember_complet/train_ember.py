"""EMBER2024 en totalité, doublons retirés (première occurrence gardée, par sha256).
Apprentissage : toutes les lignes uniques des archives *_train, moins 40 000 tirées au hasard
pour l'arrêt anticipé. Le test n'est pas touché pendant l'apprentissage.
Usage : train_ember.py sortie_dossier [--sauvegarde dossier_projet]"""
import sys, os, json, time, resource, shutil, gzip, argparse
import numpy as np, lightgbm as lgb
D = 2470; B = "/data/ember_full/b"
TRAIN = ["win32_train", "win64_train", "dotnet_train"]
ap = argparse.ArgumentParser(); ap.add_argument("out"); ap.add_argument("--sauvegarde"); ap.add_argument("--arbres", type=int, default=5000)
a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
def log(*m):
    print(time.strftime("%H:%M:%S"), *m, flush=True)

def shas(name):
    return [json.loads(l)["sha256"] for l in open(f"{B}/{name}.meta.jsonl")]

seen = set(); parts = []
for name in TRAIN:
    y = np.fromfile(f"{B}/{name}.y", dtype=np.int8)
    s = shas(name); assert len(s) == len(y)
    keep = []
    for i, h in enumerate(s):
        if h not in seen:
            seen.add(h); keep.append(i)
    keep = np.array(keep, np.int64)
    x = np.memmap(f"{B}/{name}.b", dtype=np.uint8, mode="r", shape=(len(y), D))
    parts.append((name, x, keep, y[keep]))
    log(name, "lignes", len(y), "uniques", len(keep), "malveillants", int(y[keep].sum()))
n = sum(len(p[2]) for p in parts); log("total uniques", n)
rng = np.random.default_rng(2024)
es_global = np.zeros(n, bool); es_global[rng.choice(n, 40000, replace=False)] = True

class Seq(lgb.Sequence):
    def __init__(self, x, idx):
        self.x, self.idx, self.batch_size = x, idx, 8192
    def __getitem__(self, i):
        return np.asarray(self.x[self.idx[i]], dtype=np.float64)
    def __len__(self):
        return len(self.idx)

seqs, ys, es_x, es_y, off = [], [], [], [], 0
for name, x, keep, y in parts:
    m = es_global[off:off + len(keep)]; off += len(keep)
    seqs.append(Seq(x, keep[~m])); ys.append(y[~m])
    es_x.append(np.asarray(x[keep[m]], dtype=np.float32)); es_y.append(y[m])
ytr = np.concatenate(ys).astype(np.float32); es_x = np.concatenate(es_x); es_y = np.concatenate(es_y).astype(np.float32)
json.dump({"apprentissage": int(len(ytr)), "malveillants": int(ytr.sum()), "arret_anticipe": int(len(es_y))}, open(f"{a.out}/donnees.json", "w"))
log("apprentissage", len(ytr), "arrêt anticipé", len(es_y))

params = dict(objective="binary", learning_rate=0.05, num_leaves=128, min_data_in_leaf=50,
              feature_fraction=0.4, bagging_fraction=0.5, bagging_freq=1, max_bin=255,
              use_missing=False, zero_as_missing=False, num_threads=4, force_col_wise=True,
              verbose=-1, metric=["auc", "binary_logloss"], seed=2024)
t = time.time()
dtrain = lgb.Dataset(seqs, label=ytr, params={"max_bin": 255, "use_missing": False, "verbose": -1,
                     "force_col_wise": True, "bin_construct_sample_cnt": 200000}, free_raw_data=True)
dtrain.construct(); log("dataset", int(time.time() - t), "s, mémoire max", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024, "Mo")
dval = lgb.Dataset(es_x, label=es_y, reference=dtrain)
init = f"{a.out}/ckpt.txt" if os.path.exists(f"{a.out}/ckpt.txt") else None
done0 = lgb.Booster(model_file=init).num_trees() if init else 0
if init: log("reprise depuis", done0, "arbres")

def ckpt(env):
    it = done0 + env.iteration + 1
    if it % 25 == 0:
        r = {k: v for _, k, v, _ in env.evaluation_result_list}
        log("arbres", it, "auc", round(r["auc"], 6), "perte", round(r["binary_logloss"], 6), "mémoire", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024)
    if it % 100 == 0:
        env.model.save_model(f"{a.out}/ckpt.tmp"); os.replace(f"{a.out}/ckpt.tmp", f"{a.out}/ckpt.txt")
        if a.sauvegarde:
            os.makedirs(a.sauvegarde, exist_ok=True)
            with open(f"{a.out}/ckpt.txt", "rb") as f, gzip.open(f"{a.sauvegarde}/ckpt.classes.txt.gz.tmp", "wb", 6) as g:
                shutil.copyfileobj(f, g)
            os.replace(f"{a.sauvegarde}/ckpt.classes.txt.gz.tmp", f"{a.sauvegarde}/ckpt.classes.txt.gz")

bst = lgb.train(params, dtrain, a.arbres - done0, valid_sets=[dval], valid_names=["es"], init_model=init,
                callbacks=[lgb.early_stopping(100, verbose=False), ckpt])
best = bst.best_iteration or bst.num_trees()
bst.save_model(f"{a.out}/final.classes.txt", num_iteration=best)
log("fin : arbres", best, "en", int(time.time() - t), "s")
