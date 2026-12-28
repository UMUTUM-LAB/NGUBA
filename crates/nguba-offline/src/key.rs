//! Clé USB de secours : téléchargement, contrôle et écriture (côté Windows).
//!
//! Le dépôt de mises à jour publie `secours-latest.json`, signé avec la même
//! clé Ed25519 que les règles. Il donne l'adresse et l'empreinte SHA-256 d'une
//! archive qui contient les fichiers de la clé. L'archive est contrôlée puis
//! écrite à partir des mêmes octets, gardés en mémoire : un fichier remplacé
//! sur le disque entre les deux n'est jamais utilisé.
//!
//! La clé est une simple partition FAT32 : tout PC à démarrage UEFI sait lire
//! `EFI/BOOT/BOOTX64.EFI`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

pub const MANIFEST: &str = "secours-latest.json";
/// Nom de volume de la clé (11 caractères au plus en FAT32), aussi cherché par `nguba-secours`.
pub const LABEL: &str = "NGUBA_CLE";
/// Taille minimale de la clé (les fichiers, plus la place des rapports).
pub const MIN_SIZE: u64 = 900_000_000;
/// Windows ne sait pas formater en FAT32 au-delà de 32 Go.
#[cfg(any(windows, test))]
const MAX_FAT32_MB: u64 = 32_000;
/// Limites contre une archive démesurée.
const MAX_ARCHIVE: u64 = 700 * 1024 * 1024;
const MAX_UNPACKED: u64 = 900 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Release {
    pub version: String,
    pub date: String,
    /// Adresse https complète, ou chemin relatif au dossier des mises à jour.
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

/// Contrôle la signature et le contenu du manifeste.
pub fn parse_manifest(bytes: &[u8], sig: &str, public_key_hex: &str) -> Result<Release, String> {
    nguba_engine::bundle::verify_detached_with(bytes, sig, public_key_hex).map_err(|e| e.to_string())?;
    let r: Release = serde_json::from_slice(bytes).map_err(|e| format!("manifeste illisible : {e}"))?;
    let version_ok = !r.version.is_empty() && r.version.len() < 20 && r.version.chars().all(|c| c.is_ascii_digit() || c == '.');
    let hash_ok = r.sha256.len() == 64 && r.sha256.chars().all(|c| c.is_ascii_hexdigit());
    if !version_ok || !hash_ok || r.size == 0 || r.size > MAX_ARCHIVE || r.url.starts_with("http://") {
        return Err("manifeste de la clé refusé".into());
    }
    Ok(r)
}

/// Clé USB branchée, telle que Windows la décrit.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Disk {
    pub number: u32,
    pub model: String,
    pub size: u64,
    pub volumes: Vec<Volume>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Volume {
    pub letter: String,
    pub label: String,
    pub size: u64,
    pub free: u64,
}

impl Disk {
    /// Déjà préparée par Nguba ?
    pub fn is_rescue(&self) -> bool {
        self.volumes.iter().any(|v| v.label.eq_ignore_ascii_case(LABEL))
    }
}

// Seulement ce que Windows déclare « amovible » : un disque dur externe, qui
// contient souvent des sauvegardes, n'est jamais proposé.
const DISKS_PS: &str = r#"$ErrorActionPreference='SilentlyContinue'
$r=@(Get-CimInstance Win32_DiskDrive|Where-Object{$_.PNPDeviceID -like 'USB*' -and $_.MediaType -eq 'Removable Media' -and $_.Size -gt 0}|ForEach-Object{
$v=@($_|Get-CimAssociatedInstance -ResultClassName Win32_DiskPartition|Get-CimAssociatedInstance -ResultClassName Win32_LogicalDisk|ForEach-Object{@{letter=[string]$_.DeviceID;label=[string]$_.VolumeName;size=[uint64]$_.Size;free=[uint64]$_.FreeSpace}})
@{number=[int]$_.Index;model=[string]$_.Model;size=[uint64]$_.Size;volumes=$v}})
ConvertTo-Json -Compress -Depth 4 -InputObject $r
exit 0"#;

/// Clés USB utilisables.
pub fn disks() -> Result<Vec<Disk>, String> {
    let out = crate::powershell(DISKS_PS)?;
    let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut l: Vec<Disk> = if out.is_empty() { vec![] } else { serde_json::from_str(&out).map_err(|e| format!("liste des clés illisible : {e}"))? };
    l.retain(|d| !d.volumes.iter().any(|v| v.letter.eq_ignore_ascii_case(&system)));
    l.sort_by_key(|d| d.number);
    Ok(l)
}

/// La clé choisie à l'écran est-elle toujours la même ? Les numéros de disque
/// changent quand on débranche : le modèle et la taille doivent correspondre.
fn confirm(list: &[Disk], number: u32, size: u64, model: &str) -> Result<Disk, String> {
    list.iter()
        .find(|d| d.number == number && d.size == size && d.model == model)
        .cloned()
        .ok_or_else(|| "La clé choisie n'est plus branchée, ou une autre a pris sa place. Rien n'a été effacé : choisissez-la de nouveau.".into())
}

/// Le PC peut-il démarrer sur la clé ?
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Boot {
    /// `UEFI` ou `Legacy`.
    pub firmware: String,
    pub arch: String,
}

pub fn boot() -> Boot {
    Boot {
        firmware: std::env::var("firmware_type").unwrap_or_default(),
        // Celle du PC, y compris quand Nguba tourne en émulation x64 sur ARM.
        arch: std::env::var("PROCESSOR_ARCHITEW6432").or_else(|_| std::env::var("PROCESSOR_ARCHITECTURE")).unwrap_or_default(),
    }
}

/// Avancement, lu par l'interface pendant que l'outil administrateur travaille.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Progress {
    /// `download`, `format`, `write`, `check`, `done`.
    pub step: String,
    pub percent: u8,
}

pub fn work_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("secours")
}

pub fn progress_path(data_dir: &Path) -> PathBuf {
    work_dir(data_dir).join("progression.json")
}

pub fn progress(data_dir: &Path) -> Progress {
    std::fs::read(progress_path(data_dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn set_progress(data_dir: &Path, step: &str, percent: u64) {
    let p = Progress { step: step.into(), percent: percent.min(100) as u8 };
    if let Ok(b) = serde_json::to_vec(&p) {
        let _ = nguba_engine::safefs::write_verified(&progress_path(data_dir), &b, true);
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Manifeste publié, vérifié avec la clé publique de Nguba.
pub fn latest(base_url: &str) -> Result<Release, String> {
    let base = base_url.trim_end_matches('/');
    let get = |n: &str| nguba_update::fetch_limited(&format!("{base}/{n}"), 1 << 20, |_| {});
    let sig = String::from_utf8(get(&format!("{MANIFEST}.sig"))?).map_err(|_| "signature illisible".to_string())?;
    parse_manifest(&get(MANIFEST)?, &sig, nguba_engine::bundle::PUBLIC_KEY_HEX)
}

/// Archive de la clé : celle déjà téléchargée si elle est intacte, sinon la publiée.
fn archive(base_url: &str, r: &Release, data_dir: &Path) -> Result<Vec<u8>, String> {
    let dir = work_dir(data_dir);
    nguba_engine::safefs::create_dirs_no_links(&dir).map_err(|e| e.to_string())?;
    let cached = dir.join(format!("cle-{}.zip", r.version));
    let want = r.sha256.to_lowercase();
    if let Ok(b) = nguba_engine::safefs::read_verified(&cached) {
        if sha256(&b) == want {
            return Ok(b);
        }
    }
    let url = if r.url.starts_with("https://") { r.url.clone() } else { format!("{}/{}", base_url.trim_end_matches('/'), r.url) };
    let mut last = u64::MAX;
    let bytes = nguba_update::fetch_limited(&url, r.size + 1, |n| {
        let pc = n * 100 / r.size;
        if pc != last {
            last = pc;
            set_progress(data_dir, "download", pc);
        }
    })?;
    if sha256(&bytes) != want {
        return Err("Le fichier téléchargé ne correspond pas à l'empreinte signée : il est refusé et la clé n'a pas été touchée.".into());
    }
    // Garder l'archive évite un nouveau téléchargement ; un échec ici est sans conséquence.
    for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        if e.file_name().to_string_lossy().ends_with(".zip") {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let _ = nguba_engine::safefs::write_verified(&cached, &bytes, true);
    Ok(bytes)
}

/// Fichiers de l'archive, avec des noms sans danger (pas de `..`, pas de racine).
pub fn unpack(zip: &[u8]) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    let bad = |e: zip::result::ZipError| format!("archive de la clé illisible : {e}");
    let mut z = zip::ZipArchive::new(Cursor::new(zip)).map_err(bad)?;
    let (mut out, mut total) = (Vec::new(), 0u64);
    for i in 0..z.len() {
        let f = z.by_index(i).map_err(bad)?;
        if f.is_dir() {
            continue;
        }
        let name = f.enclosed_name().ok_or("archive de la clé refusée : nom de fichier dangereux")?;
        let mut b = Vec::new();
        f.take(MAX_UNPACKED - total + 1).read_to_end(&mut b).map_err(|e| e.to_string())?;
        total += b.len() as u64;
        if total > MAX_UNPACKED {
            return Err("archive de la clé refusée : trop grosse".into());
        }
        out.push((name, b));
    }
    if !out.iter().any(|(n, _)| n == Path::new("EFI/BOOT/BOOTX64.EFI")) {
        return Err("archive de la clé incomplète".into());
    }
    Ok(out)
}

/// Écrit les fichiers à la racine de la clé, puis les relit pour les comparer.
pub fn write_files(root: &Path, files: &[(PathBuf, Vec<u8>)], mut progress: impl FnMut(&str, u64)) -> Result<(), String> {
    let total: u64 = files.iter().map(|(_, b)| b.len() as u64).sum::<u64>().max(1);
    let mut done = 0u64;
    for (name, bytes) in files {
        let p = root.join(name);
        let fail = |e: std::io::Error| format!("écriture de {} sur la clé : {e}", name.display());
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(fail)?;
        }
        let mut f = std::fs::File::create(&p).map_err(fail)?;
        for chunk in bytes.chunks(4 << 20) {
            f.write_all(chunk).map_err(fail)?;
            done += chunk.len() as u64;
            progress("write", done * 100 / total);
        }
        f.sync_all().map_err(fail)?;
    }
    done = 0;
    for (name, bytes) in files {
        let back = std::fs::read(root.join(name)).map_err(|e| format!("relecture de {} : {e}", name.display()))?;
        if &back != bytes {
            return Err(format!("La clé n'a pas gardé {} correctement : elle est peut-être abîmée. Essayez-en une autre.", name.display()));
        }
        done += bytes.len() as u64;
        progress("check", done * 100 / total);
    }
    Ok(())
}

/// Commandes de `diskpart`. Seul un nombre y est inséré.
#[cfg(any(windows, test))]
fn diskpart_script(number: u32, size: u64, rescue: bool) -> String {
    let limit = if rescue && size / 1_048_576 > MAX_FAT32_MB { format!(" size={MAX_FAT32_MB}") } else { String::new() };
    let format = if rescue { format!("format fs=fat32 quick label={LABEL}") } else { "format fs=exfat quick label=CLE".into() };
    format!("select disk {number}\r\nclean\r\nconvert mbr noerr\r\ncreate partition primary{limit}\r\nselect partition 1\r\n{format}\r\nassign noerr\r\nexit\r\n")
}

/// Efface et formate le disque `number`, puis renvoie la racine du nouveau volume.
#[cfg(windows)]
pub fn format_disk(number: u32, size: u64, rescue: bool) -> Result<PathBuf, String> {
    use std::process::Stdio;
    // Par l'entrée standard : aucun fichier de commandes qu'un autre programme pourrait modifier.
    let mut child = crate::system_tool("diskpart.exe").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| format!("diskpart : {e}"))?;
    child.stdin.take().ok_or("diskpart : entrée fermée")?.write_all(diskpart_script(number, size, rescue).as_bytes()).map_err(|e| format!("diskpart : {e}"))?;
    let out = child.wait_with_output().map_err(|e| format!("diskpart : {e}"))?;
    let label = if rescue { LABEL } else { "CLE" };
    let ps = format!("$ErrorActionPreference='SilentlyContinue';$v=Get-Partition -DiskNumber {number}|Get-Volume|Where-Object{{$_.FileSystemLabel -eq '{label}' -and $_.DriveLetter}}|Select-Object -First 1;[string]$v.DriveLetter;exit 0");
    for _ in 0..15 {
        let l = crate::powershell(&ps)?;
        if l.len() == 1 && l.chars().all(|c| c.is_ascii_alphabetic()) {
            return Ok(PathBuf::from(format!("{l}:\\")));
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    let detail = String::from_utf8_lossy(&out.stdout);
    let tail: Vec<&str> = detail.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    Err(format!("Windows n'a pas pu préparer la clé. Vérifiez qu'elle n'est pas protégée en écriture. ({})", tail[tail.len().saturating_sub(3)..].join(" ")))
}

#[cfg(not(windows))]
pub fn format_disk(_number: u32, _size: u64, _rescue: bool) -> Result<PathBuf, String> {
    Err("Disponible uniquement sous Windows.".into())
}

/// Règles signées de ce PC, ajoutées à la clé si elles existent : la clé
/// revérifie leur signature et prend les plus récentes.
fn with_rules(mut files: Vec<(PathBuf, Vec<u8>)>, data_dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let dir = nguba_engine::bundle::rules_dir(data_dir);
    if nguba_engine::bundle::load_installed(data_dir).is_some() {
        for n in [nguba_engine::bundle::BUNDLE_FILE, nguba_engine::bundle::SIG_FILE] {
            if let Ok(b) = nguba_engine::safefs::read_verified(&dir.join(n)) {
                files.push((Path::new("nguba/rules").join(n), b));
            }
        }
    }
    files
}

/// Prépare la clé choisie (tout son contenu est effacé). En administrateur.
pub fn create(base_url: &str, data_dir: &Path, number: u32, size: u64, model: &str) -> Result<String, String> {
    confirm(&disks()?, number, size, model)?;
    if size < MIN_SIZE {
        return Err("Cette clé est trop petite : il faut au moins 1 Go.".into());
    }
    set_progress(data_dir, "download", 0);
    let release = latest(base_url).map_err(|e| format!("Clé de secours indisponible : {e}"))?;
    let files = with_rules(unpack(&archive(base_url, &release, data_dir)?)?, data_dir);
    // Le téléchargement a pu durer : on revérifie juste avant d'effacer.
    confirm(&disks()?, number, size, model)?;
    set_progress(data_dir, "format", 0);
    let root = format_disk(number, size, true)?;
    let mut last = (String::new(), 0);
    write_files(&root, &files, |step, pc| {
        if last != (step.to_string(), pc) {
            last = (step.to_string(), pc);
            set_progress(data_dir, step, pc);
        }
    })?;
    set_progress(data_dir, "done", 100);
    let mut msg = format!("La clé de secours {} est prête ({}).", release.version, root.display());
    if let Some(w) = secure_boot_warning() {
        msg.push('\n');
        msg.push_str(&w);
    }
    Ok(msg)
}

/// Rend une clé de secours à l'usage normal (efface tout). En administrateur.
pub fn erase(number: u32, size: u64, model: &str) -> Result<String, String> {
    if !confirm(&disks()?, number, size, model)?.is_rescue() {
        return Err("Ce n'est pas une clé de secours de Nguba : rien n'a été effacé.".into());
    }
    let root = format_disk(number, size, false)?;
    Ok(format!("La clé est vide et utilisable normalement ({}).", root.display()))
}

/// Certains PC récents refusent, d'origine, tout système autre que Windows.
fn secure_boot_warning() -> Option<String> {
    let ps = "$ErrorActionPreference='SilentlyContinue';if(Confirm-SecureBootUEFI){$d=[Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI db).bytes);if($d -match 'Microsoft Corporation UEFI CA 2011|Microsoft UEFI CA 2023'){'ok'}else{'non'}}else{'ok'};exit 0";
    (crate::powershell(ps).ok()?.trim() == "non").then(|| {
        "Attention : le démarrage sécurisé de ce PC n'accepte que Windows. Dans le BIOS, activez l'autorité tierce de Microsoft (« Microsoft 3rd Party UEFI CA ») avant de démarrer sur la clé.".into()
    })
}

/// Redémarre sur le menu de Windows qui permet de choisir la clé
/// (« Utiliser un périphérique »).
#[cfg(windows)]
pub fn reboot_menu() -> Result<(), String> {
    let o = crate::system_tool("shutdown.exe").args(["/r", "/o", "/t", "3"]).output().map_err(|e| e.to_string())?;
    if o.status.success() { Ok(()) } else { Err(format!("Windows a refusé de redémarrer (code {}).", o.status.code().unwrap_or(-1))) }
}

#[cfg(not(windows))]
pub fn reboot_menu() -> Result<(), String> {
    Err("Disponible uniquement sous Windows.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(number: u32, size: u64) -> Disk {
        Disk { number, model: "SanDisk Ultra".into(), size, volumes: vec![] }
    }

    fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (n, b) in files {
            w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(b).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn a_swapped_disk_is_refused() {
        let l = [disk(2, 16), disk(3, 32)];
        assert!(confirm(&l, 2, 16, "SanDisk Ultra").is_ok());
        assert!(confirm(&l, 2, 32, "SanDisk Ultra").is_err(), "numéro repris par une autre clé");
        assert!(confirm(&l, 3, 32, "Disque WD").is_err());
        assert!(confirm(&[], 2, 16, "SanDisk Ultra").is_err());
    }

    #[test]
    fn diskpart_commands() {
        let s = diskpart_script(4, 64_000_000_000, true);
        assert!(s.starts_with("select disk 4\r\nclean\r\n"));
        assert!(s.contains("size=32000") && s.contains("fs=fat32 quick label=NGUBA_CLE"));
        assert!(!diskpart_script(4, 8_000_000_000, true).contains("size="));
        assert!(LABEL.len() <= 11);
    }

    #[test]
    fn manifest_must_be_signed_and_sane() {
        // Signature d'une autre clé, ou absente : refus avant toute lecture.
        let m = br#"{"version":"1.2.0","date":"2026-12-28","url":"x.zip","sha256":"00","size":1}"#;
        assert!(parse_manifest(m, &"00".repeat(64), nguba_engine::bundle::PUBLIC_KEY_HEX).is_err());
    }

    #[test]
    fn unpack_refuses_dangerous_or_incomplete_archives() {
        assert!(unpack(&zip_of(&[("EFI/BOOT/BOOTX64.EFI", b"x"), ("../evil", b"x")])).is_err());
        assert!(unpack(&zip_of(&[("vmlinuz", b"x")])).is_err());
        assert!(unpack(b"pas une archive").is_err());
        assert_eq!(unpack(&zip_of(&[("EFI/BOOT/BOOTX64.EFI", b"x"), ("nguba/vmlinuz", b"y")])).unwrap().len(), 2);
    }

    #[test]
    fn files_are_written_and_read_back() {
        let d = tempfile::tempdir().unwrap();
        let files = vec![(PathBuf::from("EFI/BOOT/BOOTX64.EFI"), vec![1u8; 10]), (PathBuf::from("nguba/a"), vec![2u8; 20])];
        let mut steps = Vec::new();
        write_files(d.path(), &files, |s, p| steps.push((s.to_string(), p))).unwrap();
        assert_eq!(std::fs::read(d.path().join("nguba/a")).unwrap(), vec![2u8; 20]);
        assert_eq!(steps.last(), Some(&("check".to_string(), 100)));
    }
}
