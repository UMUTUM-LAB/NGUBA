"""Compare le modèle actuel (m1, valeurs réelles) et le nouveau (classes) sur tout le test EMBER2024,
doublons retirés. Seuils pris sur les sains de test (Win32+Win64+.NET), comme meta.json."""
import sys, json, numpy as np, lightgbm as lgb
D = 2470; B = "/data/ember_full/b"; M1 = "/data/ember_full/m1"
TESTS = ["win32_test", "win64_test", "dotnet_test", "challenge"]
new = lgb.Booster(model_file=sys.argv[1]); out_path = sys.argv[2]
P = {"actuel": {}, "nouveau": {}}; Y = {}
for t in TESTS:
    y = np.fromfile(f"{B}/{t}.y", dtype=np.int8)
    s = [json.loads(l)["sha256"] for l in open(f"{B}/{t}.meta.jsonl")]
    _, first = np.unique(np.array(s), return_index=True); keep = np.sort(first)
    x = np.memmap(f"{B}/{t}.b", dtype=np.uint8, mode="r", shape=(len(y), D))
    pn = np.concatenate([new.predict(np.asarray(x[keep[i:i + 50000]], dtype=np.float32)) for i in range(0, len(keep), 50000)])
    P["actuel"][t] = np.load(f"{M1}/{t}.p.npy")[keep]; P["nouveau"][t] = pn; Y[t] = y[keep]
    print(t, "lignes", len(y), "uniques", len(keep), "malveillants", int(y[keep].sum()), flush=True)
res = {"tests": {t: {"uniques": int(len(Y[t])), "malveillants": int(Y[t].sum())} for t in TESTS}}
from sklearn.metrics import roc_auc_score
for k in P:
    ben = np.concatenate([P[k][t][Y[t] == 0] for t in TESTS[:3]])
    yy = np.concatenate([Y[t] for t in TESTS[:3]]); pp = np.concatenate([P[k][t] for t in TESTS[:3]])
    r = {"auc_pe": float(roc_auc_score(yy, pp))}
    for fpr in (1e-2, 1e-3, 1e-4):
        thr = float(np.quantile(ben, 1 - fpr)); row = {"seuil": thr, "fp_mesure": float((ben >= thr).mean())}
        for t in TESTS:
            row[t] = float((P[k][t][Y[t] == 1] >= thr).mean())
        r[str(fpr)] = row
    res[k] = r
json.dump(res, open(out_path, "w"), indent=1); print(json.dumps(res, indent=1))
np.savez(out_path.replace(".json", ".npz"), **{f"{k}_{t}": P[k][t] for k in P for t in TESTS}, **{f"y_{t}": Y[t] for t in TESTS})
