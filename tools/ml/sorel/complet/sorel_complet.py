# Lecture COMPLÈTE de SOREL-20M (LMDB « ember_features », 77 Go, lu au fil de l'eau
# depuis le S3 public de Sophos) pour l'entraînement sur tous les programmes.
#   index  : clé (sha256) -> page de la valeur, pour TOUS les programmes de meta.db
#   lots   : vecteurs d'apprentissage quantifiés (bins.py) en 10 lots, lot = floor(h*10)
#            avec h = sha256[:8] / 0xFFFFFFFF (le lot 0 contient le modèle actuel)
#   score  : validation + test en entier, notés à la volée par des modèles (rien stocké)
# Données PRIVÉES (conditions SOREL) : rien de tout cela ne va sur GitHub.
import sys, os, struct, subprocess, sqlite3, zlib, json, threading, time
import numpy as np
import msgpack
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
URL = "https://sorel-20m.s3.amazonaws.com/09-DEC-2020/processed-data/ember_features/data.mdb"
PAGE = 4096
TOTAL_PAGES = 18765950 + 1
CHUNK_PAGES = 16384
WORKERS = 12
D = 2381
W = os.environ.get("SOREL_WORK", "/data/sorel")
TRAIN_SPLIT = 1543542570.0
TEST_SPLIT = 1547279640.0
NCHUNKS = (TOTAL_PAGES + CHUNK_PAGES - 1) // CHUNK_PAGES


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def fetch(i):
    a = i * CHUNK_PAGES * PAGE
    b = min((i + 1) * CHUNK_PAGES, TOTAL_PAGES) * PAGE - 1
    for attempt in range(8):
        r = subprocess.run(["curl", "-s", "--fail", "-r", f"{a}-{b}", URL], capture_output=True)
        if r.returncode == 0 and len(r.stdout) == b - a + 1:
            return r.stdout
        time.sleep(2 + attempt * 3)
    raise RuntimeError(f"bloc {i} illisible")


def chunks(first=0, last=NCHUNKS):
    q, lock, nxt = {}, threading.Condition(), [first]

    def worker():
        while True:
            with lock:
                i = nxt[0]
                if i >= last:
                    return
                nxt[0] += 1
                while len(q) > WORKERS * 2:
                    lock.wait()
            data = fetch(i)
            with lock:
                q[i] = data
                lock.notify_all()

    for _ in range(WORKERS):
        threading.Thread(target=worker, daemon=True).start()
    for i in range(first, last):
        with lock:
            while i not in q:
                lock.wait()
            data = q.pop(i)
            lock.notify_all()
        yield i * CHUNK_PAGES, data
        if i % 50 == 0:
            log(f"bloc {i}/{NCHUNKS}")


def meta():
    """Tous les programmes de meta.db : sha, étiquette, partie (0 app., 1 valid., 2 test), lot."""
    c = sqlite3.connect(f"{W}/meta.db")
    shas, mal, split = [], [], []
    for sha, m, t in c.execute("select sha256, is_malware, rl_fs_t from meta"):
        shas.append(sha)
        mal.append(int(m))
        split.append(0 if t <= TRAIN_SPLIT else (2 if t >= TEST_SPLIT else 1))
    h = np.array([int(s[:8], 16) for s in shas], dtype=np.float64) / 0xFFFFFFFF
    lot = np.minimum((h * 10).astype(np.int8), 9)
    return shas, np.array(mal, np.int8), np.array(split, np.int8), lot


def index():
    shas, mal, split, lot = meta()
    log("programmes dans meta.db", len(shas), "app.", int((split == 0).sum()), "valid.", int((split == 1).sum()), "test", int((split == 2).sum()))
    pos = {s.encode(): i for i, s in enumerate(shas)}
    page = np.full(len(shas), -1, np.int64)
    size = np.zeros(len(shas), np.int64)
    inline = {}
    dup = 0
    for base, data in chunks():
        for k in range(len(data) // PAGE):
            p = data[k * PAGE:(k + 1) * PAGE]
            pgno, flags = struct.unpack_from("<QxxH", p, 0)
            if pgno != base + k or not flags & 0x02 or flags & 0x04:
                continue
            lower, upper = struct.unpack_from("<HH", p, 12)
            if not (16 <= lower <= upper <= PAGE):
                continue
            for j in range((lower - 16) // 2):
                off = struct.unpack_from("<H", p, 16 + 2 * j)[0]
                if off + 8 > PAGE:
                    continue
                lo, hi, fl, ks = struct.unpack_from("<HHHH", p, off)
                i = pos.get(p[off + 8: off + 8 + ks])
                if i is None:
                    continue
                if page[i] != -1 or i in inline:
                    dup += 1
                sz = lo | (hi << 16)
                if fl & 0x01:
                    page[i] = struct.unpack_from("<Q", p, off + 8 + ks)[0]
                    size[i] = sz
                else:
                    inline[i] = p[off + 8 + ks: off + 8 + ks + sz]
    found = (page != -1)
    for i in inline:
        found[i] = True
    log("trouvés", int(found.sum()), "dont en ligne", len(inline), "doublons", dup)
    np.savez(f"{W}/index_complet.npz", page=page, size=size, mal=mal, split=split, lot=lot)
    with open(f"{W}/index_inline.bin", "wb") as f:
        for i, v in inline.items():
            f.write(struct.pack("<QI", i, len(v)) + v)
    with open(f"{W}/shas.txt", "w") as f:
        f.write("\n".join(shas) + "\n")


def iter_inline(wanted=None):
    """Valeurs rangées dans les pages feuilles, lues du fichier sans tout charger."""
    with open(f"{W}/index_inline.bin", "rb") as f:
        while True:
            h = f.read(12)
            if not h:
                break
            i, n = struct.unpack("<QI", h)
            v = f.read(n)
            if wanted is None or wanted[i]:
                yield i, v


def load_index():
    z = np.load(f"{W}/index_complet.npz")
    z = {k: z[k] for k in z.files}
    if "inline" not in z:
        m = np.zeros(len(z["page"]), bool)
        for i, _ in iter_inline():
            m[i] = True
        z["inline"] = m
        np.savez(f"{W}/index_complet.npz", **z)
    return z


def values(rows, z):
    """Produit (ligne, octets bruts) pour les lignes demandées, en un passage du fichier."""
    rows = np.asarray(rows)
    want = np.zeros(len(z["page"]), bool)
    want[rows] = True
    yield from iter_inline(want & z["inline"])
    ov = rows[(z["page"][rows] >= 0) & ~z["inline"][rows]]
    order = np.argsort(z["page"][ov])
    starts = z["page"][ov][order]
    who = ov[order]
    sizes = z["size"][who]
    pending = {}
    ptr = 0
    for base, data in chunks():
        npg = len(data) // PAGE
        for start in list(pending):
            i, sz, buf = pending[start]
            buf += data[: sz - len(buf)]
            if len(buf) >= sz:
                del pending[start]
                yield i, bytes(buf[:sz])
            else:
                pending[start] = (i, sz, buf)
        end = base + npg
        while ptr < len(starts) and starts[ptr] < end:
            pg, i, sz = int(starts[ptr]), int(who[ptr]), int(sizes[ptr])
            ptr += 1
            k = pg - base
            if struct.unpack_from("<Q", data, k * PAGE)[0] != pg:
                continue
            b = k * PAGE + 16
            buf = bytearray(data[b: b + sz])
            if len(buf) >= sz:
                yield i, bytes(buf)
            else:
                pending[pg] = (i, sz, buf)


_CUTS = None


def _init(cutsp):
    global _CUTS
    from convert import load_cuts
    _CUTS = load_cuts(cutsp)


def _decode_bin(batch):
    from bins import binarize
    ids, vs = [], []
    for i, raw in batch:
        try:
            v = np.asarray(msgpack.loads(zlib.decompress(raw), strict_map_key=False)[0], dtype=np.float32)
        except Exception:
            continue
        if v.shape[0] != D:
            continue
        ids.append(i)
        vs.append(v)
    if not vs:
        return ids, b""
    return ids, binarize(np.stack(vs), _CUTS).tobytes()


def _decode_float(batch):
    ids, vs = [], []
    for i, raw in batch:
        try:
            v = np.asarray(msgpack.loads(zlib.decompress(raw), strict_map_key=False)[0], dtype=np.float32)
        except Exception:
            continue
        if v.shape[0] == D:
            ids.append(i)
            vs.append(v)
    return ids, (np.stack(vs) if vs else np.zeros((0, D), np.float32))


def batched(it, n=2000):
    b = []
    for x in it:
        b.append(x)
        if len(b) == n:
            yield b
            b = []
    if b:
        yield b


def lots(wanted):
    """Écrit lot{k}.b / .y / .ids (classes uint8, étiquettes, n° de ligne dans meta.db)."""
    pool = Pool(3, initializer=_init, initargs=(f"{W}/cuts.npz",))  # avant de charger l'index (mémoire)
    z = load_index()
    shas_split, lotv, mal = z["split"], z["lot"], z["mal"]
    rows = np.where((shas_split == 0) & np.isin(lotv, wanted) & ((z["page"] >= 0) | z["inline"]))[0]
    log("lots", wanted, "lignes à lire", len(rows), "par lot", {k: int((lotv[rows] == k).sum()) for k in wanted})
    files = {k: (open(f"{W}/lot{k}.b.part", "wb"), open(f"{W}/lot{k}.y.part", "wb"), open(f"{W}/lot{k}.ids.part", "wb")) for k in wanted}
    counts = {k: 0 for k in wanted}
    with pool:
        for ids, blob in pool.imap(_decode_bin, batched(values(rows, z)), chunksize=1):
            arr = np.frombuffer(blob, np.uint8).reshape(len(ids), D) if ids else None
            ids = np.array(ids, np.int64)
            for k in wanted:
                m = lotv[ids] == k
                if m.any():
                    fb, fy, fi = files[k]
                    fb.write(arr[m].tobytes())
                    fy.write(mal[ids[m]].tobytes())
                    fi.write(ids[m].tobytes())
                    counts[k] += int(m.sum())
    for k in wanted:
        for f in files[k]:
            f.close()
        for ext in ("b", "y", "ids"):
            os.replace(f"{W}/lot{k}.{ext}.part", f"{W}/lot{k}.{ext}")
    log("écrits", counts)
    json.dump({str(k): counts[k] for k in wanted}, open(f"{W}/lots_{'_'.join(map(str, wanted))}.json", "w"))


def score(models_json, out):
    """Note validation + test en entier avec plusieurs modèles (valeurs réelles), sans rien stocker d'autre que les probabilités."""
    import lightgbm as lgb
    pool = Pool(3)
    z = load_index()
    models = {k: lgb.Booster(model_file=p) for k, p in json.load(open(models_json)).items()}
    rows = np.where((z["split"] > 0) & ((z["page"] >= 0) | z["inline"]))[0]
    log("à noter", len(rows), "modèles", list(models))
    res = {k: [] for k in models}
    idl = []
    from collections import deque

    def bounded(it, depth=6):
        """Comme imap, mais au plus `depth` lots en vol : la notation est lente, sinon les
        lots décodés s'empilent en mémoire (arrêt par manque de mémoire le 2026-12-29)."""
        q = deque()
        for b in it:
            q.append(pool.apply_async(_decode_float, (b,)))
            if len(q) >= depth:
                yield q.popleft().get()
        while q:
            yield q.popleft().get()

    done = 0
    with pool:
        for ids, x in bounded(batched(values(rows, z))):
            done += len(ids)
            if done // 200000 != (done - len(ids)) // 200000:
                log("notés", done)
            if not ids:
                continue
            idl.append(np.array(ids, np.int64))
            for k, m in models.items():
                res[k].append(m.predict(x, num_threads=2))
    ids = np.concatenate(idl)
    np.savez(out, ids=ids, split=z["split"][ids], mal=z["mal"][ids], **{k: np.concatenate(v) for k, v in res.items()})
    log("notés", len(ids))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "index":
        index()
    elif cmd == "shas":
        open(f"{W}/shas.txt", "w").write("\n".join(meta()[0]) + "\n")
    elif cmd == "lots":
        lots([int(v) for v in sys.argv[2].split(",")])
    elif cmd == "score":
        score(sys.argv[2], sys.argv[3])
