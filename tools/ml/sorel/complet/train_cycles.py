# Entraînement sur TOUS les lots SOREL alors que la mémoire (15 Go) n'en contient
# qu'environ deux à la fois : gradient boosting par étapes. Chaque étape prend un lot
# (0, 1, ..., 9, 0, 1, ...), part de la prédiction du modèle courant sur ce lot
# (init_score) et ajoute des arbres ; les arbres sont mis bout à bout dans un seul modèle.
# L'état est enregistré après chaque étape (reprise possible après réinitialisation).
# Usage : train_cycles.py DOSSIER [--par-etape 100] [--feuilles 128] [--max-arbres 6000]
import sys, os, json, time, argparse, resource, shutil
import numpy as np
import lightgbm as lgb
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

D = 2381
W = os.environ.get("SOREL_WORK", "/data/sorel")
ap = argparse.ArgumentParser()
ap.add_argument("dir")
ap.add_argument("--par-etape", type=int, default=100)
ap.add_argument("--feuilles", type=int, default=128)
ap.add_argument("--lr", type=float, default=0.1)
ap.add_argument("--max-arbres", type=int, default=6000)
ap.add_argument("--patience", type=int, default=10, help="étapes sans progrès avant l'arrêt")
ap.add_argument("--fixe", action="store_true", help="nombre d'arbres fixe par étape (pas d'arrêt anticipé dans l'étape)")
ap.add_argument("--sauvegarde", default="", help="dossier où copier l'état après chaque étape")
a = ap.parse_args()
os.makedirs(a.dir, exist_ok=True)
MODEL = f"{a.dir}/modele.classes.txt"
STATE = f"{a.dir}/etat.json"


def log(*x):
    print(time.strftime("%H:%M:%S"), *x, flush=True)


def rss():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024


def split_model(text):
    head, rest = text.split("\nTree=", 1)
    body, foot = ("Tree=" + rest).split("end of trees", 1)
    trees = ["Tree=" + t for t in body.split("Tree=") if t.strip()]
    head = "\n".join(l for l in head.split("\n") if not l.startswith("tree_sizes="))
    return head + "\n\n", trees, "end of trees" + foot


def merge(old_text, new_text):
    if old_text is None:
        h, t, f = split_model(new_text)
        return h + "".join(t) + f, len(t)
    h, t1, _ = split_model(old_text)
    _, t2, f = split_model(new_text)
    out = []
    for i, tr in enumerate(t1 + t2):
        out.append(f"Tree={i}" + tr[tr.index("\n"):])
    return h + "".join(out) + f, len(t1) + len(t2)


def lot(k):
    y = np.fromfile(f"{W}/lot{k}.y", dtype=np.int8)
    return np.memmap(f"{W}/lot{k}.b", dtype=np.uint8, mode="r", shape=(len(y), D)), y


class Seq(lgb.Sequence):
    batch_size = 16384

    def __init__(self, x):
        self.x = x

    def __getitem__(self, i):
        return np.asarray(self.x[i], dtype=np.float64)

    def __len__(self):
        return self.x.shape[0]


def raw_scores(bst, x, name=None):
    """Score brut du modèle courant ; avec un nom, mis en cache sur disque et complété
    seulement par les arbres ajoutés depuis (gain de temps quand le modèle grossit)."""
    if bst is None:
        return np.zeros(x.shape[0])
    n = bst.num_trees()
    start, base = 0, None
    if name:
        f = f"{a.dir}/scores_{name}.npz"
        if os.path.exists(f):
            z = np.load(f)
            if int(z["n"]) <= n and len(z["s"]) == x.shape[0]:
                start, base = int(z["n"]), z["s"]
    if base is not None and start == n:
        return base
    add = np.concatenate([bst.predict(np.asarray(x[i:i + 100000], dtype=np.float32), raw_score=True,
                                      start_iteration=start, num_iteration=n - start)
                          for i in range(0, x.shape[0], 100000)])
    out = add if base is None else base + add
    if name:
        np.savez(f"{a.dir}/scores_{name}.tmp.npz", s=out, n=n)
        os.replace(f"{a.dir}/scores_{name}.tmp.npz", f"{a.dir}/scores_{name}.npz")
    return out


yv = np.fromfile(f"{W}/sorel_valid.y", dtype=np.int8)
xv = np.fromfile(f"{W}/valid.b", dtype=np.uint8).reshape(-1, D)
pick = np.sort(np.random.default_rng(42).choice(len(yv), 40000, replace=False))
es_x, es_y = xv[pick].astype(np.float32), yv[pick].astype(np.float32)
del xv

state = json.load(open(STATE)) if os.path.exists(STATE) else {"etape": 0, "arbres": 0, "historique": [], "meilleure_perte": None, "sans_progres": 0}
cur_text = open(MODEL).read() if os.path.exists(MODEL) else None
params = dict(objective="binary", learning_rate=a.lr, num_leaves=a.feuilles, min_data_in_leaf=100,
              feature_fraction=0.4, bagging_fraction=0.5, bagging_freq=1, max_bin=255,
              num_threads=4, force_col_wise=True, verbose=-1, metric=["auc", "binary_logloss"],
              boost_from_average=False)
dp = {"max_bin": 255, "verbose": -1, "force_col_wise": True, "bin_construct_sample_cnt": 100000}
from sklearn.metrics import roc_auc_score, log_loss

while state["arbres"] < a.max_arbres and state["sans_progres"] < a.patience:
    T0 = time.time()
    k = state["etape"] % 10
    cur = lgb.Booster(model_str=cur_text) if cur_text else None
    x, y = lot(k)
    init = raw_scores(cur, x, f"lot{k}")
    es_init = raw_scores(cur, es_x, "es")
    dtrain = lgb.Dataset([Seq(x)], label=y.astype(np.float32), init_score=init, params=dp, free_raw_data=True)
    dval = lgb.Dataset(es_x, label=es_y, init_score=es_init, reference=dtrain)
    params["seed"] = 42 + state["etape"]
    bst = lgb.train(params, dtrain, a.par_etape, valid_sets=[dval], valid_names=["es"],
                    callbacks=[] if a.fixe else [lgb.early_stopping(30, verbose=False)])
    n_new = a.par_etape if a.fixe else (bst.best_iteration or a.par_etape)
    new_text = bst.model_to_string(num_iteration=n_new)
    merged, ntrees = merge(cur_text, new_text)
    p = 1 / (1 + np.exp(-(es_init + bst.predict(es_x, raw_score=True, num_iteration=n_new))))
    auc, loss = float(roc_auc_score(es_y, p)), float(log_loss(es_y, p))
    # contrôle : le modèle fusionné doit donner exactement init + nouveaux arbres
    chk = lgb.Booster(model_str=merged).predict(es_x[:2000], raw_score=True)
    assert np.allclose(chk, es_init[:2000] + bst.predict(es_x[:2000], raw_score=True, num_iteration=n_new), atol=1e-6), "fusion incorrecte"
    best = state["meilleure_perte"]
    if best is None or loss < best - 1e-5:
        state["meilleure_perte"], state["sans_progres"] = loss, 0
    else:
        state["sans_progres"] += 1
    cur_text = merged
    open(MODEL + ".tmp", "w").write(merged)
    os.replace(MODEL + ".tmp", MODEL)
    state["etape"] += 1
    state["arbres"] = ntrees
    state["historique"].append({"etape": state["etape"], "lot": k, "lr": a.lr, "lignes": int(len(y)), "nouveaux_arbres": int(n_new), "arbres": ntrees,
                                 "auc_es": auc, "perte_es": loss, "duree_s": int(time.time() - T0), "memoire_max_mo": rss()})
    json.dump(state, open(STATE + ".tmp", "w"), indent=1)
    os.replace(STATE + ".tmp", STATE)
    log(json.dumps(state["historique"][-1]))
    if a.sauvegarde:
        os.makedirs(a.sauvegarde, exist_ok=True)
        import gzip
        with open(MODEL, "rb") as fi, gzip.open(f"{a.sauvegarde}/modele.classes.txt.gz.tmp", "wb", compresslevel=6) as fo:
            shutil.copyfileobj(fi, fo)
        os.replace(f"{a.sauvegarde}/modele.classes.txt.gz.tmp", f"{a.sauvegarde}/modele.classes.txt.gz")
        shutil.copy(STATE, f"{a.sauvegarde}/etat.json")
    del dtrain, dval, bst, cur
log("fin : arbres", state["arbres"], "étapes", state["etape"])
