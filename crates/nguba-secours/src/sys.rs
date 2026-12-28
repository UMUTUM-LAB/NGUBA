//! Appels au système Linux de la clé : partitions, montage, BitLocker, arrêt.

use crate::pc::{self, Kind};
use std::ffi::CString;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Trace dans le journal du noyau (visible sur la console série des essais).
pub fn log(msg: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open("/dev/kmsg") {
        let _ = f.write_all(format!("<4>nguba-secours: {}\n", msg.replace('\n', " ")).as_bytes());
    }
}

#[derive(Debug, Clone)]
pub struct Partition {
    pub device: PathBuf,
    pub size: u64,
    pub kind: Option<Kind>,
    pub mount_id: Option<Vec<u8>>,
    /// Partition de la clé de secours elle-même.
    pub is_key: bool,
}

fn read_at(p: &Path, at: u64, n: usize) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(p)?;
    f.seek(SeekFrom::Start(at))?;
    let mut b = Vec::new();
    f.take(n as u64).read_to_end(&mut b)?;
    Ok(b)
}

fn number(p: PathBuf) -> Option<u64> {
    std::fs::read_to_string(p).ok()?.trim().parse().ok()
}

/// FAT32 portant le nom de volume de la clé.
fn is_key(sector: &[u8]) -> bool {
    let label = nguba_offline::key::LABEL.as_bytes();
    sector.get(82..87) == Some(b"FAT32") && sector.get(71..82).is_some_and(|l| l.trim_ascii_end() == label)
}

pub fn partitions() -> Vec<Partition> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/sys/class/block").into_iter().flatten().flatten() {
        let sys = e.path();
        if !sys.join("partition").exists() {
            continue;
        }
        let device = Path::new("/dev").join(e.file_name());
        // Les tailles de /sys sont toujours en secteurs de 512 octets.
        let (Some(start), Some(size)) = (number(sys.join("start")), number(sys.join("size"))) else { continue };
        let Ok(first) = read_at(&device, 0, 512) else { continue };
        let disk_sys = std::fs::canonicalize(&sys).ok().and_then(|p| p.parent().map(Path::to_path_buf));
        let mount_id = disk_sys.and_then(|d| {
            let sector = number(d.join("queue/logical_block_size"))? as usize;
            let head = read_at(&Path::new("/dev").join(d.file_name()?), 0, 256 * 1024).ok()?;
            pc::mount_id(&head, sector, start * 512)
        });
        out.push(Partition { device, size: size * 512, kind: pc::kind(&first), mount_id, is_key: is_key(&first) });
    }
    out.sort_by(|a, b| a.device.cmp(&b.device));
    out
}

fn cstr(p: &Path) -> CString {
    use std::os::unix::ffi::OsStrExt;
    CString::new(p.as_os_str().as_bytes()).unwrap_or_default()
}

pub fn mount(device: &Path, at: &Path, fs: &str, write: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(at)?;
    let options = if fs == "vfat" { c"iocharset=utf8,utf8" } else { c"iocharset=utf8" };
    let fs = CString::new(fs)?;
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | if write { 0 } else { libc::MS_RDONLY };
    // SAFETY: chaînes terminées par zéro, vivantes pendant l'appel.
    let r = unsafe { libc::mount(cstr(device).as_ptr(), cstr(at).as_ptr(), fs.as_ptr(), flags, options.as_ptr().cast()) };
    if r != 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

pub fn umount(at: &Path) -> std::io::Result<()> {
    // SAFETY: chaîne terminée par zéro.
    if unsafe { libc::umount2(cstr(at).as_ptr(), 0) } != 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

/// Identifiants des clés de récupération, tels que Microsoft les affiche.
pub fn recovery_ids(dump: &str) -> Vec<String> {
    let (mut out, mut guid) = (Vec::new(), String::new());
    for l in dump.lines().map(str::trim) {
        if let Some(g) = l.strip_prefix("GUID:") {
            guid = g.trim().to_uppercase();
        } else if l.starts_with("Protection:") && l.contains("recovery") && !guid.is_empty() {
            out.push(guid.clone());
        }
    }
    out
}

pub fn bitlocker_ids(device: &Path) -> Vec<String> {
    let o = Command::new("cryptsetup").arg("bitlkDump").arg(device).stdin(Stdio::null()).output();
    o.map(|o| recovery_ids(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default()
}

/// Ouvre une partition BitLocker. La clé passe par l'entrée standard, jamais
/// par la ligne de commande.
pub fn bitlocker_open(device: &Path, name: &str, key: &str) -> Result<PathBuf, String> {
    let mut c = Command::new("cryptsetup")
        .args(["open", "--type", "bitlk", "--key-file", "-"])
        .arg(device)
        .arg(name)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    c.stdin.take().ok_or("entrée fermée")?.write_all(key.as_bytes()).map_err(|e| e.to_string())?;
    let o = c.wait_with_output().map_err(|e| e.to_string())?;
    match o.status.code() {
        Some(0) => Ok(Path::new("/dev/mapper").join(name)),
        Some(2) => Err("Cette clé n'est pas celle de ce disque. Vérifiez l'identifiant de clé.".into()),
        _ => Err(format!("Ouverture impossible : {}", String::from_utf8_lossy(&o.stderr).trim())),
    }
}

/// Avance l'horloge du système (celle du PC n'est pas modifiée).
pub fn shift_clock(secs: i64) {
    // SAFETY: structures locales initialisées ; un échec laisse l'heure telle quelle.
    unsafe {
        let mut t: libc::timespec = std::mem::zeroed();
        if libc::clock_gettime(libc::CLOCK_REALTIME, &mut t) == 0 {
            t.tv_sec += secs;
            libc::clock_settime(libc::CLOCK_REALTIME, &t);
        }
    }
}

pub fn memory_mb() -> u64 {
    let t = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    t.lines().find_map(|l| l.strip_prefix("MemTotal:")).and_then(|l| l.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(2_000_000) / 1024
}

pub fn sync() {
    // SAFETY: sans argument.
    unsafe { libc::sync() };
}

pub fn power(off: bool) {
    sync();
    // SAFETY: appel sans mémoire partagée ; ne revient pas en cas de succès.
    unsafe { libc::reboot(if off { libc::RB_POWER_OFF } else { libc::RB_AUTOBOOT }) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_key_ids() {
        let dump = "Keyslots:\n 0: VMK\n\tGUID:           \taaaa-1\n\tProtection:     \tVMK protected with TPM\n 1: VMK\n\tGUID: bbbb-2\n\tProtection: VMK protected with recovery passphrase\n";
        assert_eq!(recovery_ids(dump), ["BBBB-2"]);
    }

    #[test]
    fn rescue_key_is_recognised() {
        let mut s = vec![b' '; 512];
        s[82..87].copy_from_slice(b"FAT32");
        s[71..80].copy_from_slice(b"NGUBA_CLE");
        assert!(is_key(&s));
        s[71] = b'X';
        assert!(!is_key(&s));
    }
}
