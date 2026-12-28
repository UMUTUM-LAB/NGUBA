#!/bin/bash
# Construit la clé USB de secours de Nguba : une archive dont le contenu se
# copie à la racine d'une clé FAT32.
#
#   construire.sh <nguba-secours> <dossier de sortie>
#
# À lancer en root sur Debian (version publiée) ou Ubuntu (essais). Le
# chargeur (shim, GRUB) et le noyau sont les paquets signés de la
# distribution, sans modification : le démarrage sécurisé reste actif.
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
prog=$(readlink -f "$1"); out=$(mkdir -p "$2" && readlink -f "$2")
here=$(cd "$(dirname "$0")" && pwd)
. /etc/os-release
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
version=$("$prog" --version | cut -d' ' -f2)

apt-get install -y -qq --no-install-recommends busybox-static cryptsetup-bin kmod cpio zstd zip >/dev/null
case $ID in
  debian) meta=linux-image-amd64 vendor=debian ;;
  ubuntu) meta=linux-image-generic vendor=ubuntu ;;
  *) echo "distribution non prévue : $ID" >&2; exit 1 ;;
esac
kernel=$(apt-cache depends "$meta" | sed -n 's/.*Depends: \(linux-image-[0-9].*\)/\1/p' | head -1)
abi=${kernel#linux-image-}
pkgs=("$kernel" shim-signed grub-efi-amd64-signed)
[ "$ID" = ubuntu ] && pkgs+=("linux-modules-$abi" "linux-modules-extra-$abi")
mkdir "$work/deb" "$work/sys"
(cd "$work/deb" && apt-get download -qq "${pkgs[@]}" 2>/dev/null || apt-get download "${pkgs[@]}")
for d in "$work"/deb/*.deb; do dpkg-deb -x "$d" "$work/sys"; done
mods=$(find "$work/sys" -type d -path "*lib/modules/$abi" | head -1)

# --- système en mémoire ---
r=$work/root
mkdir -p "$r"/{bin,sbin,etc,usr/bin,usr/sbin,"lib/modules/$abi",lib64,proc,sys,dev,run,tmp}
cp /bin/busybox "$r/bin/"
for a in sh mount mkdir echo grep printf find cat sort xargs sleep read; do ln -s busybox "$r/bin/$a"; done
install -m755 "$here/init" "$r/init"
install -m755 "$prog" "$r/usr/bin/nguba-secours"
install -m755 "$(command -v cryptsetup)" "$r/usr/sbin/cryptsetup"
install -m755 "$(command -v modprobe)" "$r/sbin/modprobe"
# Bibliothèques nécessaires, au même endroit que sur la distribution.
{ for f in "$r/usr/bin/nguba-secours" "$r/usr/sbin/cryptsetup" "$r/sbin/modprobe"; do ldd "$f"; done; } |
  grep -o '/[^ ]*' | sort -u | while read -r l; do install -D -m755 "$(readlink -f "$l")" "$r$l"; done

# Pilotes utiles à un PC éteint : disques, USB, claviers, chiffrement, NTFS.
# Pas de réseau ni de Bluetooth : la clé ne peut rien envoyer.
(cd "$mods" && find kernel -name '*.ko*' | grep -E \
  '^kernel/(drivers/(ata|nvme|scsi|usb/(host|storage|core|common|dwc3|typec)|mmc|memstick|md|block|hid|input/(serio|keyboard|mouse)|i2c|spi|pinctrl|mfd|platform/surface|pci|phy|message/fusion|virtio|acpi)|fs/(ntfs3|fat|nls)|lib|crypto|arch/x86/crypto|block)/' |
  grep -vE 'drivers/(scsi/(fcoe|libfc|cxg|bnx|qla|lpfc|bfa|be2iscsi|elx|fnic|qed)|block/(drbd|rbd|nbd|zram)|usb/typec/altmodes)' > "$work/liste")
(cd "$mods" && cpio -pdm --quiet "$r/lib/modules/$abi" < "$work/liste")
cp "$mods"/modules.{order,builtin,builtin.modinfo} "$r/lib/modules/$abi/"
depmod -b "$r" "$abi"
grep -q ntfs3 "$work/liste" && grep -q dm-crypt "$work/liste" || { echo "pilotes indispensables absents" >&2; exit 1; }

# --- contenu de la clé ---
k=$work/cle
mkdir -p "$k/EFI/BOOT" "$k/EFI/$vendor" "$k/nguba" "$k/licences"
(cd "$r" && find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --quiet --owner=0:0) | zstd -19 -T0 -q -o "$k/nguba/initrd.img"
cp "$(find "$work/sys" -name "vmlinuz-$abi")" "$k/nguba/vmlinuz"
shim=$(find "$work/sys/usr/lib/shim" -name 'shimx64.efi.signed*' | sort | tail -1)
cp "$shim" "$k/EFI/BOOT/BOOTX64.EFI"
cp "$(find "$work/sys/usr/lib/grub" -name 'grubx64.efi.signed' | head -1)" "$k/EFI/BOOT/grubx64.efi"
cp "$here/grub.cfg" "$k/EFI/$vendor/grub.cfg"
cp "$here/LISEZ-MOI.txt" "$k/LISEZ-MOI.txt"
sed -i 's/$/\r/' "$k/LISEZ-MOI.txt"
cp "$here/../../LICENSE" "$k/licences/Nguba-Apache-2.0.txt"

# Logiciels libres redistribués, avec leur version exacte et leur licence.
{
  echo "Cette clé contient des logiciels libres de $PRETTY_NAME, non modifiés."
  echo "Leur code source exact accompagne la clé sur la page de téléchargement de Nguba"
  echo "(fichier nguba-cle-sources.tar), et reste disponible sur $HOME_URL"
  echo
  echo "paquet binaire = version (paquet source = version)"
} > "$k/licences/LOGICIELS-LIBRES.txt"
owners=$({ for f in /bin/busybox "$(command -v cryptsetup)" "$(command -v modprobe)"; do echo "$f"; ldd "$f" 2>/dev/null | grep -o '/[^ ]*' || true; done; ldd "$prog" | grep -o '/[^ ]*'; } | sort -u |
  while read -r f; do dpkg -S "$f" 2>/dev/null || dpkg -S "$(readlink -f "$f")" 2>/dev/null || dpkg -S "/usr$f" 2>/dev/null || true; done | grep -v '^diversion' | cut -d: -f1 | sort -u)
: > "$out/sources.txt"
note() { # <paquet> <version> <source> <version source>
  echo "$1 = $2 ($3 = $4)" >> "$k/licences/LOGICIELS-LIBRES.txt"; echo "$3=$4" >> "$out/sources.txt"; }
for p in $owners; do note "$p" $(dpkg-query -W -f '${Version} ${source:Package} ${source:Version}\n' "$p" | head -1); cp "/usr/share/doc/$p/copyright" "$k/licences/$p.txt"; done
for d in "$work"/deb/*.deb; do note "$(dpkg-deb -f "$d" Package)" $(dpkg-deb -W --showformat '${Version} ${source:Package} ${source:Version}' "$d"); done
# Les paquets signés n'ont que la signature pour source : le code est dans un autre paquet.
if [ "$ID" = debian ]; then
  deb_version() { dpkg-deb -f "$work"/deb/"$1"_*.deb Version; }
  v=$(deb_version "$kernel"); echo "linux=${v%+b*}" >> "$out/sources.txt"
  # 1+2.12+9+deb13u4 signe grub2 2.12-9+deb13u4.
  v=$(deb_version grub-efi-amd64-signed); v=${v#*+}; echo "grub2=${v/+/-}" >> "$out/sources.txt"
  # 1.51~1+deb13u1+16.1-2~deb13u1 contient shim 16.1-2~deb13u1.
  v=$(deb_version shim-signed); echo "shim=${v##*+}" >> "$out/sources.txt"
fi
find "$work/sys/usr/share/doc" -name copyright | while read -r f; do cp -L "$f" "$k/licences/$(basename "$(dirname "$f")").txt" 2>/dev/null || true; done
sort -u -o "$out/sources.txt" "$out/sources.txt"

rm -f "$out/nguba-cle-secours.zip"
(cd "$k" && zip -q -r -X "$out/nguba-cle-secours.zip" .)
(cd "$out" && sha256sum nguba-cle-secours.zip > nguba-cle-secours.zip.sha256)
echo "Clé de secours $version ($PRETTY_NAME, noyau $abi) : $(du -h "$out/nguba-cle-secours.zip" | cut -f1), initrd $(du -h "$k/nguba/initrd.img" | cut -f1)"
