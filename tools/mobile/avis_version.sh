#!/usr/bin/env bash
# Prépare l'avis signé de nouvelle version de l'application Android. Ne publie rien.
# Usage : RULES_SIGNING_KEY=... avis_version.sh DOSSIER_DES_APK DEPOT_DES_MISES_A_JOUR "Nouveautés en une phrase"
# À lancer après la publication de la version : l'avis vise les fichiers de la page de téléchargement.
set -euo pipefail
ICI=$(cd "$(dirname "$0")/../.." && pwd)
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ICI/Cargo.toml" | head -1)
PAGE=https://github.com/UMUTUM-LAB/NGUBA/releases
python3 -I - "$VERSION" "$PAGE" "$1" "$2/nguba-android.json" "$3" <<'PY'
import hashlib, json, os, sys
version, page, dossier, sortie, notes = sys.argv[1:]
apk = {}
for abi in ("arm64", "armv7"):
    nom = f"Nguba-{version}-{abi}.apk"
    f = os.path.join(dossier, nom)
    apk[abi] = {"url": f"{page}/download/{version}/{nom}", "sha256": hashlib.sha256(open(f, "rb").read()).hexdigest(), "size": os.path.getsize(f)}
json.dump({"version": version, "url": f"{page}/tag/{version}", "notes": notes, "apk": apk}, open(sortie, "w"), ensure_ascii=False, indent=1)
PY
for A in arm64 armv7; do
  EN_LIGNE=$(curl -fsSL --retry 3 "$PAGE/download/$VERSION/Nguba-$VERSION-$A.apk" | sha256sum | cut -c1-64)
  [ "$EN_LIGNE" = "$(sha256sum "$1/Nguba-$VERSION-$A.apk" | cut -c1-64)" ] || { rm "$2/nguba-android.json"; echo "Le fichier en ligne n'est pas celui du dossier : $A"; exit 1; }
done
cargo build -q --manifest-path "$ICI/Cargo.toml" -p nguba-update --bin nguba-rules-tool
"${CARGO_TARGET_DIR:-$ICI/target}/debug/nguba-rules-tool" sign "$2/nguba-android.json"
