#!/usr/bin/env python3
"""Essai complet de la clé de secours dans une machine virtuelle.

Fabrique le disque d'un faux PC Windows (GPT + NTFS) et une clé FAT32, démarre
la clé avec le démarrage sécurisé actif, joue la partie de l'utilisateur au
clavier, puis contrôle le disque et la clé.

  essai.py <nguba-cle-secours.zip> <dossier de travail> [--veille] [--bitlocker IMAGE CLE]

Image et clé pour --bitlocker : tests/bitlk-images.tar.xz de cryptsetup (images.conf, ligne RP).

Outils : qemu-system-x86_64, OVMF (clés Microsoft), ntfs-3g, dosfstools, mtools, sfdisk ;
pour --bitlocker, cryptsetup et python3-cryptography.
"""
import argparse, json, os, re, shutil, socket, subprocess, sys, time, zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-" + "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()
MB = 1 << 20


def run(*a, **k):
    return subprocess.run([str(x) for x in a], check=True, capture_output=True, **k).stdout


def die(msg):
    sys.exit("ECHEC : " + msg)


class Mounted:
    """Volume NTFS d'une image, monté avec ntfs-3g (un autre pilote que celui de la clé)."""

    def __init__(self, img, work):
        self.img, self.dir = img, work / "mnt"

    def __enter__(self):
        self.dir.mkdir(exist_ok=True)
        run("ntfs-3g", self.img, self.dir)
        return self.dir

    def __exit__(self, *_):
        run("umount", self.dir)


def windows_volume(img, work, asleep):
    with open(img, "wb") as f:
        f.truncate(300 * MB)
    run("mkntfs", "-F", "-Q", "-p", "2048", "-L", "Windows", img)
    with Mounted(img, work) as m:
        def put(rel, data):
            p = m / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        put("Windows/System32/config/SYSTEM", (HERE / "../../crates/nguba-secours/tests/SYSTEM.hive").read_bytes())
        put("Users/Eric/Downloads/facture été.com", EICAR)
        put("Users/Eric/Documents/lettre.txt", b"bonjour")
        put("Program Files (x86)/qNxeSN/qNxeSN.dll", b"MZ" + bytes(4000))
        put("Windows/WinSxS/amd64_x/w.com", EICAR)
        os.link(m / "Windows/WinSxS/amd64_x/w.com", m / "Windows/System32/w.com")
        put("ProgramData/Nguba/events.jsonl", b'{"event":"started"}\n')
        for i in range(400):
            put(f"Windows/System32/lib{i}.dll", b"MZ" + bytes([i % 251]) * 20000)
        if asleep:
            put("hiberfil.sys", b"HIBR" + bytes(4096))


def bitlocker_volume(image, key, out, work):
    """Volume BitLocker réel : en-têtes d'une image d'essai de cryptsetup, contenu NTFS à nous.

    Les images de cryptsetup n'ont que les en-têtes écrits par Windows (le reste
    est vidé). On y chiffre un NTFS avec la clé du volume, comme le fait Windows.
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    pw = work / "recuperation"
    pw.write_text(key)
    dump = run("cryptsetup", "bitlkDump", "-q", "--dump-volume-key", "--key-file", pw, image).decode()
    pw.unlink()
    fvek = bytes.fromhex(re.sub(r"\s", "", re.search(r"MK dump:\s*((?:[0-9a-f]{2}\s+)+)", dump).group(1)))
    areas = [(int(o), int(n)) for o, n in re.findall(r"Offset:\s*(\d+).*\n\s*Size:\s*(\d+)", run("cryptsetup", "bitlkDump", image).decode())]
    head, head_len = areas[-1]

    plain = work / "clair.ntfs"
    with open(plain, "wb") as f:
        f.truncate(Path(image).stat().st_size)
    run("mkntfs", "-F", "-Q", "-L", "Photos", plain)
    with Mounted(plain, work) as m:
        (m / "Rangement").mkdir()
        (m / "Rangement/caché.com").write_bytes(EICAR)
    data = plain.read_bytes()
    if any(data[o:o + n].strip(b"\0") for o, n in areas):
        die("le NTFS d'essai recouvre les en-têtes BitLocker")

    disk = bytearray(Path(image).read_bytes())

    def put(at, chunk):
        for i in range(0, len(chunk), 512):
            sector = (at + i) // 512
            e = Cipher(algorithms.AES(fvek), modes.XTS(sector.to_bytes(16, "little"))).encryptor()
            disk[at + i:at + i + 512] = e.update(chunk[i:i + 512])

    # Le début du volume est rangé ailleurs : sa place est prise par l'en-tête BitLocker.
    put(head, data[:head_len])
    at = head_len
    for o, n in sorted(areas) + [(len(data), 0)]:
        put(at, data[at:o])
        at = o + n
    out.write_bytes(disk)


def gpt_disk(disk, parts):
    """Assemble des partitions (image, GUID) dans un disque GPT."""
    script, at = "label: gpt\n", 2048
    for img, guid in parts:
        n = -(-img.stat().st_size // 512)
        script += f"start={at}, size={n}, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, uuid={guid}\n"
        at += n + (-n % 2048)
    with open(disk, "wb") as f:
        f.truncate((at + 4096) * 512)
    run("sfdisk", "-q", disk, input=script.encode())
    at = 2048
    for img, _ in parts:
        run("dd", f"if={img}", f"of={disk}", "bs=1M", f"seek={at * 512}", "oflag=seek_bytes", "conv=notrunc")
        n = -(-img.stat().st_size // 512)
        at += n + (-n % 2048)


def key_image(archive, img, work):
    tree = work / "cle"
    shutil.rmtree(tree, ignore_errors=True)
    zipfile.ZipFile(archive).extractall(tree)
    for cfg in tree.glob("EFI/*/grub.cfg"):
        # Seule différence avec la vraie clé : le journal sort aussi sur le port série.
        cfg.write_text(cfg.read_text().replace("quiet loglevel=0", "console=ttyS0,115200 console=tty0 nguba.journal"))
    size = sum(f.stat().st_size for f in tree.rglob("*") if f.is_file()) // MB + 80
    part = work / "cle.part"
    with open(part, "wb") as f:
        f.truncate(size * MB)
    run("mkfs.vfat", "-F", "32", "-n", "NGUBA_CLE", part)
    run("mcopy", "-s", "-Q", "-i", part, *tree.iterdir(), "::/")
    with open(img, "wb") as f:
        f.truncate((size + 2) * MB)
    run("sfdisk", "-q", img, input=b"label: dos\nstart=2048, type=c, bootable\n")
    run("dd", f"if={part}", f"of={img}", "bs=1M", "seek=1", "conv=notrunc")


class Vm:
    def __init__(self, disk, key, work, shots):
        self.work, self.shots, self.n = work, shots, 0
        self.log = work / "serie.log"
        self.log.write_bytes(b"")
        vars_ = work / "vars.fd"
        shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.ms.fd", vars_)
        sock = work / "qmp"
        sock.unlink(missing_ok=True)
        kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
        self.p = subprocess.Popen([
            "qemu-system-x86_64", "-machine", "q35,smm=on", "-accel", "kvm" if kvm else "tcg,thread=multi",
            "-cpu", "host" if kvm else "max", "-smp", "4", "-m", "3072", "-no-reboot", "-display", "none",
            "-nic", "none", "-rtc", "base=localtime",
            "-global", "driver=cfi.pflash01,property=secure,value=on",
            "-drive", "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
            "-drive", f"if=pflash,format=raw,unit=1,file={vars_}",
            "-device", "qemu-xhci", "-drive", f"if=none,id=cle,format=raw,file={key}",
            "-device", "usb-storage,drive=cle,bootindex=0,removable=on",
            "-drive", f"if=none,id=pc,format=raw,file={disk}", "-device", "nvme,serial=pc,drive=pc,bootindex=1",
            "-serial", f"file:{self.log}", "-qmp", f"unix:{sock},server=on,wait=off"])
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.1)
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(str(sock))
        self.f = self.s.makefile("rw")
        self.f.readline()
        self.cmd("qmp_capabilities")

    def cmd(self, name, **a):
        self.f.write(json.dumps({"execute": name, "arguments": a}) + "\n")
        self.f.flush()
        while True:
            r = json.loads(self.f.readline())
            if "return" in r:
                return r["return"]
            if "error" in r:
                die(f"QEMU {name} : {r['error']}")

    def shot(self, name):
        if self.shots:
            time.sleep(1.5)
            self.cmd("screendump", filename=str(self.shots / f"{name}.png"), format="png")

    def key(self, *codes):
        for c in codes:
            self.cmd("send-key", keys=[{"type": "qcode", "data": c}])
            time.sleep(0.15)

    def wait(self, pattern, limit=600):
        """Attend une ligne du journal de nguba-secours et renvoie la correspondance."""
        end = time.time() + limit
        while time.time() < end:
            lines = [l for l in self.log.read_text(errors="replace").splitlines() if "nguba-secours:" in l]
            for i, l in enumerate(lines[self.n:]):
                m = re.search(pattern, l)
                if m:
                    self.n += i + 1
                    print("  ", l[l.index("nguba-secours:"):].strip(), flush=True)
                    time.sleep(1)
                    return m
            if self.p.poll() is not None:
                break
            time.sleep(0.3)
        if self.p.poll() is None:
            self.cmd("screendump", filename=str(self.work / "echec.png"), format="png")
            self.p.kill()
        print(self.log.read_text(errors="replace")[-3000:])
        die(f"jamais vu : {pattern}")


def start_pc(disk, key, work, shots):
    """Démarre le faux PC sur la clé.

    Sur les machines de GitHub, l'UEFI de QEMU ne voit parfois pas la clé et
    abandonne avant d'en lire le premier fichier. La même clé est alors
    représentée à un PC neuf : si elle était en cause, elle échouerait toujours.
    """
    for n in range(1, 5):
        vm = Vm(disk, key, work, shots)
        end = time.time() + 120
        while time.time() < end and vm.p.poll() is None:
            log = vm.log.read_text(errors="replace")
            if "Linux version" in log:
                return vm
            if "BdsDxe: failed to load" in log:
                break
            time.sleep(0.3)
        print(f"   démarrage {n} : l'UEFI n'a pas lu la clé", flush=True)
        vm.p.kill()
        vm.p.wait()
    die("le PC ne démarre jamais sur la clé : " + log[-500:])


def main():
    a = argparse.ArgumentParser()
    a.add_argument("archive")
    a.add_argument("travail")
    a.add_argument("--veille", action="store_true", help="Windows en veille prolongée : la quarantaine doit être refusée")
    a.add_argument("--bitlocker", nargs=2, metavar=("IMAGE", "CLE"))
    a.add_argument("--captures", type=Path)
    a = a.parse_args()
    work = Path(a.travail).resolve()
    work.mkdir(parents=True, exist_ok=True)
    if a.captures:
        a.captures = a.captures.resolve()
        a.captures.mkdir(parents=True, exist_ok=True)

    win = work / "windows.ntfs"
    windows_volume(win, work, a.veille)
    parts = [(win, "11111111-1111-1111-1111-111111111111")]
    if a.bitlocker:
        secret = work / "bitlocker.img"
        bitlocker_volume(a.bitlocker[0], a.bitlocker[1], secret, work)
        parts.append((secret, "22222222-2222-2222-2222-222222222222"))
    disk, key = work / "pc.img", work / "cle.img"
    gpt_disk(disk, parts)
    key_image(a.archive, key, work)

    t0 = time.time()
    vm = start_pc(disk, key, work, a.captures)
    if a.bitlocker:
        vm.wait("ecran bitlocker")
        vm.key(*"000011")
        vm.shot("bitlocker")
        vm.key(*["backspace"] * 6, *re.sub(r"\D", "", a.bitlocker[1]), "ret")
    volumes = int(vm.wait(r"ecran accueil volumes=(\d+)").group(1))
    if volumes != len(parts):
        die(f"{volumes} volumes ouverts au lieu de {len(parts)}")
    vm.shot("accueil")
    vm.key("ret")
    vm.wait("ecran analyse")
    if a.captures:
        time.sleep(1)
        vm.cmd("screendump", filename=str(a.captures / "analyse.png"), format="png")
    found = int(vm.wait(r"ecran resultats trouves=(\d+)", 900).group(1))
    vm.shot("resultats")
    vm.key("ret")
    vm.wait("ecran confirmation")
    vm.shot("confirmation")
    vm.key("ret")
    if a.veille:
        vm.wait("quarantaine refusee")
        vm.shot("veille")
        vm.key("ret")
    m = vm.wait(r"ecran bilan scannes=(\d+) trouves=(\d+) quarantaine=(\d+)")
    vm.shot("bilan")
    vm.key("ret")
    vm.wait("fin")
    vm.p.wait(60)
    boot = vm.log.read_text(errors="replace")
    if not re.search(r"[Ss]ecure boot enabled", boot):
        die("le démarrage sécurisé n'était pas actif")
    print(f"   durée totale : {time.time() - t0:.0f} s")

    # --- contrôle, avec un autre pilote NTFS ---
    vol = work / "apres.ntfs"
    run("dd", f"if={disk}", f"of={vol}", "bs=1M", "skip=1", f"count={win.stat().st_size // MB}")
    total = 4 if a.bitlocker else 3
    if found != total or m.group(3) != ("0" if a.veille else "1"):
        die(f"attendu {total} éléments et {'0' if a.veille else '1'} en quarantaine, obtenu {m.groups()}")
    run("ntfsfix", "-n", vol)
    with Mounted(vol, work) as d:
        target = d / "Users/Eric/Downloads/facture été.com"
        if a.veille:
            if not target.exists() or (d / "ProgramData/Nguba/Quarantine").exists():
                die("disque modifié alors que Windows est en veille prolongée")
        else:
            if target.exists():
                die("le faux virus est toujours en place")
            q = list((d / "ProgramData/Nguba/Quarantine").glob("*.json"))
            entry = json.loads(q[0].read_text())
            if entry["original_path"] != r"C:\Users\Eric\Downloads\facture été.com":
                die(f"chemin d'origine : {entry['original_path']}")
            for ext, want in (("bin", 2), ("json", 3)):
                sd = os.getxattr(q[0].with_suffix("." + ext), "system.ntfs_acl")
                dacl = int.from_bytes(sd[16:20], "little")
                owner = int.from_bytes(sd[4:8], "little")
                if sd[owner:owner + 12] != bytes([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]) or sd[dacl + 4] != want:
                    die(f"droits du fichier .{ext} : {sd.hex()}")
            events = [json.loads(l) for l in (d / "ProgramData/Nguba/events.jsonl").read_text().splitlines()]
            if [e["event"] for e in events] != ["started"] + ["threat"] * total + ["scan_finished"]:
                die(f"journal : {events}")
            if json.loads((d / "ProgramData/Nguba/offline-scan.json").read_text())["key_scan"]["quarantined"] != 1:
                die("bilan absent du PC")
        for keep in ("Windows/System32/w.com", "Program Files (x86)/qNxeSN/qNxeSN.dll", "Users/Eric/Documents/lettre.txt"):
            if not (d / keep).exists():
                die(f"{keep} a disparu")
    part = work / "cle.apres"
    run("dd", f"if={key}", f"of={part}", "bs=1M", "skip=1")
    rep = run("mcopy", "-n", "-i", part, "::/rapports/*", "-").decode("utf-8-sig")
    if "facture été.com" not in rep:
        die("rapport absent ou incomplet : " + rep)
    if a.bitlocker and "caché.com" not in rep:
        die("le faux virus du disque BitLocker n'est pas dans le rapport")
    (work / "rapport.txt").write_text(rep)
    print("OK : clé de secours")


main()
