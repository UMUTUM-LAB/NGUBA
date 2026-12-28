#!/bin/sh
# Fabrique la ruche SYSTEM d'essai des tests de nguba-secours, avec hivex
# (paquet libwin-hivex-perl), pour vérifier notre lecteur contre un autre outil.
# Usage : ruche-essai.sh <fichier de sortie>
set -eu
python3 - "$1" <<'P'
import struct, sys
# Ruche vide : en-tête, puis un bloc avec la clé racine et ses droits (obligatoires).
def cell(b):
    size = (4 + len(b) + 7) // 8 * 8
    return struct.pack("<i", -size) + b.ljust(size - 4, b"\0")
name = b"ROOT"
def root(sk):
    return cell(b"nk" + struct.pack("<HQIIIIIIIIIIIIIIIHH", 0x2C, 0, 0, 0xFFFFFFFF, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0xFFFFFFFF, sk, 0xFFFFFFFF, 0, 0, 0, 0, 0, len(name), 0) + name)
sk = 0x20 + len(root(0))
rights = struct.pack("<BBHIIII", 1, 0, 0x8000, 0, 0, 0, 0)
cells = root(sk) + cell(b"sk" + struct.pack("<HIIII", 0, sk, sk, 1, len(rights)) + rights)
size = len(cells)
free = 4096 - 32 - size
hbin = b"hbin" + struct.pack("<IIIIQI", 0, 4096, 0, 0, 0, 0) + cells + struct.pack("<i", free)
hbin = hbin.ljust(4096, b"\0")
head = b"regf" + struct.pack("<IIQIIIIIII", 1, 1, 0, 1, 3, 0, 1, 0x20, 4096, 1)
head = head.ljust(508, b"\0")
x = 0
for (v,) in struct.iter_unpack("<I", head):
    x ^= v
open(sys.argv[1], "wb").write((head + struct.pack("<I", x)).ljust(4096, b"\0") + hbin)
P
hivexregedit --merge --prefix 'HKEY_LOCAL_MACHINE\SYSTEM' "$1" <<'R'
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SYSTEM\Select]
"Current"=dword:00000001

[HKEY_LOCAL_MACHINE\SYSTEM\MountedDevices]
"\\DosDevices\\C:"=hex:44,4d,49,4f,3a,49,44,3a,11,11,11,11,11,11,11,11,11,11,11,11,11,11,11,11
"\\DosDevices\\D:"=hex:01,02,03,04,00,00,10,00,00,00,00,00

[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001]

[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control]

[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\TimeZoneInformation]
"ActiveTimeBias"=dword:ffffffc4

[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services]

[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\Spooler]
"ImagePath"="C:\\Windows\\System32\\spoolsv.exe"
"Start"=dword:00000002

[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\qNxeSN]
"ImagePath"="rundll32.exe \"C:\\Program Files (x86)\\qNxeSN\\qNxeSN.dll\",qNxeSN"
"Start"=dword:00000002
R
