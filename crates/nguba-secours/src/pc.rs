//! Ce que l'on trouve sur le disque du PC : partitions, installations de
//! Windows, lettres de lecteur, démarrages automatiques.

use crate::hive::Hive;
use std::path::{Path, PathBuf};

/// Contenu d'une partition, d'après ses premiers octets.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Ntfs,
    BitLocker,
}

pub fn kind(first_sector: &[u8]) -> Option<Kind> {
    match first_sector.get(3..11)? {
        b"NTFS    " => Some(Kind::Ntfs),
        b"-FVE-FS-" => Some(Kind::BitLocker),
        // Clé « BitLocker To Go » : FAT d'apparence, identifiant BitLocker plus loin.
        b"MSWIN4.1" if first_sector.get(424..440)? == BITLOCKER_GUID => Some(Kind::BitLocker),
        _ => None,
    }
}

const BITLOCKER_GUID: &[u8] = &[0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0, 0x01];

/// Identité d'une partition telle que Windows la note dans `MountedDevices` :
/// `DMIO:ID:` + GUID (GPT), ou signature du disque + position (MBR).
/// `disk` : début du disque, au moins jusqu'à la fin de la table GPT.
pub fn mount_id(disk: &[u8], sector: usize, start_bytes: u64) -> Option<Vec<u8>> {
    let u32at = |i: usize| Some(u32::from_le_bytes(disk.get(i..i + 4)?.try_into().ok()?));
    let u64at = |i: usize| Some(u64::from_le_bytes(disk.get(i..i + 8)?.try_into().ok()?));
    if disk.get(sector..sector + 8) == Some(b"EFI PART") {
        let table = usize::try_from(u64at(sector + 72)?).ok()?.checked_mul(sector)?;
        let (n, size) = (u32at(sector + 80)? as usize, u32at(sector + 84)? as usize);
        for i in 0..n.min(1024) {
            let e = table.checked_add(i.checked_mul(size)?)?;
            if u64at(e.checked_add(32)?)?.checked_mul(sector as u64)? == start_bytes {
                let mut id = b"DMIO:ID:".to_vec();
                id.extend(disk.get(e + 16..e + 32)?);
                return Some(id);
            }
        }
        return None;
    }
    let mut id = disk.get(0x1B8..0x1BC)?.to_vec();
    id.extend(start_bytes.to_le_bytes());
    Some(id)
}

/// Lettres de lecteur connues de Windows : (`C`, identité de la partition).
pub fn letters(system: &Hive) -> Vec<(char, Vec<u8>)> {
    let Some(k) = system.open("MountedDevices") else { return vec![] };
    system
        .values(k)
        .into_iter()
        .filter_map(|v| {
            let mut c = v.name.strip_prefix(r"\DosDevices\")?.chars();
            let l = c.next().filter(char::is_ascii_alphabetic)?.to_ascii_uppercase();
            (c.as_str() == ":").then_some((l, v.data))
        })
        .collect()
}

/// Décalage de l'horloge : Windows règle celle du PC à l'heure locale, Linux la
/// lit en temps universel. Secondes à ajouter pour obtenir la vraie heure.
pub fn clock_shift(system: &Hive) -> i64 {
    let k = format!(r"{}\Control\TimeZoneInformation", system.control_set());
    if system.value(&k, "RealTimeIsUniversal").and_then(|v| v.u32()) == Some(1) {
        return 0;
    }
    let minutes = system.value(&k, "ActiveTimeBias").and_then(|v| v.u32()).unwrap_or(0) as i32;
    if minutes.abs() > 24 * 60 { 0 } else { minutes as i64 * 60 }
}

/// Descend dans `root` sans tenir compte de la casse, comme Windows, et sans
/// suivre de lien.
pub fn find(root: &Path, rel: &str) -> Option<PathBuf> {
    rel.split(['/', '\\']).filter(|p| !p.is_empty()).try_fold(root.to_path_buf(), |dir, part| {
        if part == ".." {
            return None;
        }
        let direct = dir.join(part);
        let hit = if direct.symlink_metadata().is_ok() {
            direct
        } else {
            let want = part.to_lowercase();
            std::fs::read_dir(&dir).ok()?.flatten().find(|e| e.file_name().to_string_lossy().to_lowercase() == want)?.path()
        };
        (!hit.symlink_metadata().ok()?.file_type().is_symlink()).then_some(hit)
    })
}

/// Démarrages automatiques de chaque compte (`NTUSER.DAT`).
fn user_commands(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(users) = find(root, "Users") else { return out };
    for u in std::fs::read_dir(users).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
        let Some(h) = find(&u.path(), "NTUSER.DAT").and_then(|p| std::fs::read(p).ok()).and_then(Hive::parse) else { continue };
        for k in ["Run", "RunOnce"] {
            if let Some(k) = h.open(&format!(r"Software\Microsoft\Windows\CurrentVersion\{k}")) {
                out.extend(h.values(k).into_iter().map(|v| (format!("démarrage de {} ({})", u.file_name().to_string_lossy(), v.name), v.text())));
            }
        }
    }
    out
}

fn load_hive(root: &Path, name: &str) -> Option<Hive> {
    Hive::parse(std::fs::read(find(root, &format!("Windows/System32/config/{name}"))?).ok()?)
}

/// Une partition montée et analysable.
#[derive(Debug, Clone)]
pub struct Volume {
    pub root: PathBuf,
    /// Périphérique à monter (partition, ou partition BitLocker ouverte).
    pub device: PathBuf,
    pub size: u64,
    pub mount_id: Option<Vec<u8>>,
    pub letter: Option<char>,
    pub has_windows: bool,
}

impl Volume {
    /// Chemin tel que Windows l'écrit (`C:\Users\…`), si la lettre est connue.
    pub fn windows_path(&self, p: &Path) -> Option<String> {
        let rel = p.strip_prefix(&self.root).ok()?.to_string_lossy().replace('/', "\\");
        Some(format!("{}:\\{rel}", self.letter?))
    }
}

/// Donne leur lettre aux volumes, d'après le registre du premier Windows trouvé.
/// Renvoie sa ruche `SYSTEM`.
pub fn assign_letters(volumes: &mut [Volume]) -> Option<Hive> {
    let mut hive = None;
    for v in volumes.iter_mut() {
        v.has_windows = find(&v.root, "Windows/System32/config/SYSTEM").is_some_and(|p| p.is_file());
        if v.has_windows && hive.is_none() {
            hive = load_hive(&v.root, "SYSTEM");
        }
    }
    let map = hive.as_ref().map(letters).unwrap_or_default();
    for v in volumes.iter_mut() {
        v.letter = v.mount_id.as_ref().and_then(|id| map.iter().find(|(_, d)| d == id)).map(|(l, _)| *l);
    }
    // Registre illisible ou disque cloné : Windows se voit presque toujours en C:.
    if !volumes.iter().any(|v| v.letter == Some('C')) {
        if let Some(v) = volumes.iter_mut().find(|v| v.has_windows && v.letter.is_none()) {
            v.letter = Some('C');
        }
    }
    hive
}

/// Commandes lancées toutes seules par ce Windows : (origine, commande).
pub fn startup_commands(root: &Path) -> Vec<(String, String)> {
    let mut out = user_commands(root);
    // Tâches planifiées : un fichier XML par tâche.
    if let Some(dir) = find(root, "Windows/System32/Tasks") {
        let mut todo = vec![dir.clone()];
        let mut seen = 0;
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                seen += 1;
                let Ok(t) = e.file_type() else { continue };
                if t.is_dir() && seen < 20_000 {
                    todo.push(e.path());
                } else if t.is_file() && e.metadata().is_ok_and(|m| m.len() < 1 << 20) {
                    let name = e.path().strip_prefix(&dir).map(|p| p.to_string_lossy().replace('/', "\\")).unwrap_or_default();
                    // `-->` dans un nom de tâche couperait le commentaire ci-dessous.
                    let shown = name.replace("--", "__");
                    let Ok(b) = std::fs::read(e.path()) else { continue };
                    let xml = format!("<!-- \\{shown} -->{}", nguba_privacy::autoruns::decode_output(&b));
                    out.extend(nguba_privacy::autoruns::parse_tasks_xml(&xml).into_iter().filter(|t| t.enabled).map(|t| (format!("tâche planifiée {}", t.location), t.command)));
                }
            }
        }
    }
    if let Some(h) = load_hive(root, "SOFTWARE") {
        for k in [r"Microsoft\Windows\CurrentVersion\Run", r"Microsoft\Windows\CurrentVersion\RunOnce", r"WOW6432Node\Microsoft\Windows\CurrentVersion\Run"] {
            if let Some(k) = h.open(k) {
                out.extend(h.values(k).into_iter().map(|v| (format!("démarrage de Windows ({})", v.name), v.text())));
            }
        }
    }
    if let Some(h) = load_hive(root, "SYSTEM") {
        if let Some(k) = h.open(&format!(r"{}\Services", h.control_set())) {
            for s in h.subkeys(k) {
                let get = |n: &str| h.values(s).into_iter().find(|v| v.name.eq_ignore_ascii_case(n));
                if get("Start").and_then(|v| v.u32()) == Some(4) {
                    continue; // désactivé
                }
                if let Some(img) = get("ImagePath") {
                    out.push((format!("service {}", h.key_name(s).unwrap_or_default()), img.text()));
                }
            }
        }
    }
    out
}

/// Bibliothèques cachées derrière rundll32 (cas de qNxeSN) : (chemin Windows, origine).
pub fn hidden_libraries(commands: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = commands
        .iter()
        .filter_map(|(origin, c)| Some((nguba_behavior::exploit::disguised_library(c)?, origin.clone())))
        .collect();
    out.sort();
    out.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0));
    out
}

/// Windows a-t-il gardé une session en mémoire sur ce disque (veille prolongée
/// ou démarrage rapide) ? Écrire dessus abîmerait alors les fichiers.
pub fn hibernated(root: &Path) -> bool {
    use std::io::Read;
    let Some(p) = find(root, "hiberfil.sys") else { return false };
    let mut b = [0u8; 4];
    match std::fs::File::open(p).and_then(|mut f| f.read_exact(&mut b)) {
        Ok(()) => b.eq_ignore_ascii_case(b"hibr") || b.eq_ignore_ascii_case(b"rstr"),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_kinds() {
        let mut s = vec![0u8; 512];
        s[3..11].copy_from_slice(b"NTFS    ");
        assert_eq!(kind(&s), Some(Kind::Ntfs));
        s[3..11].copy_from_slice(b"-FVE-FS-");
        assert_eq!(kind(&s), Some(Kind::BitLocker));
        s[3..11].copy_from_slice(b"MSWIN4.1");
        assert_eq!(kind(&s), None, "simple FAT32");
        s[424..440].copy_from_slice(BITLOCKER_GUID);
        assert_eq!(kind(&s), Some(Kind::BitLocker));
        assert_eq!(kind(&s[..6]), None);
    }

    #[test]
    fn mount_ids_match_the_registry_format() {
        let mut mbr = vec![0u8; 1024];
        mbr[0x1B8..0x1BC].copy_from_slice(&[1, 2, 3, 4]);
        let id = mount_id(&mbr, 512, 1_048_576).unwrap();
        assert_eq!(id, [1, 2, 3, 4, 0, 0, 16, 0, 0, 0, 0, 0]);

        let mut gpt = vec![0u8; 8192];
        gpt[512..520].copy_from_slice(b"EFI PART");
        gpt[512 + 72] = 2;
        gpt[512 + 80] = 4;
        gpt[512 + 84] = 128;
        let e = 1024 + 128;
        gpt[e + 16..e + 32].copy_from_slice(&[7u8; 16]);
        gpt[e + 32..e + 40].copy_from_slice(&2048u64.to_le_bytes());
        assert_eq!(mount_id(&gpt, 512, 1_048_576).unwrap(), [b"DMIO:ID:".as_slice(), &[7u8; 16]].concat());
        assert_eq!(mount_id(&gpt, 512, 999), None);
        // Table annoncée hors du disque : pas d'arrêt.
        gpt[512 + 72..512 + 80].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(mount_id(&gpt, 512, 1_048_576), None);
    }

    #[test]
    fn clock_uses_the_windows_time_zone() {
        let h = Hive::parse(crate::hive::tests::sample()).unwrap();
        assert_eq!(clock_shift(&h), -3600, "Douala, Paris en hiver : UTC+1");
    }

    fn fake_windows(root: &Path) {
        let cfg = root.join("Windows/System32/config");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("SYSTEM"), crate::hive::tests::sample()).unwrap();
        let tasks = root.join("Windows/System32/Tasks");
        std::fs::create_dir_all(&tasks).unwrap();
        let xml = r#"<?xml version="1.0"?><Task><Actions><Exec><Command>rundll32.exe</Command><Arguments>"C:\Program Files (x86)\kXbQzTpa\kXbQzTpa.dll",kXbQzTpa</Arguments></Exec></Actions></Task>"#;
        let mut b = vec![0xFF, 0xFE];
        b.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(tasks.join("kXbQzTpa"), b).unwrap();
    }

    #[test]
    fn hidden_libraries_are_found_with_windows_stopped() {
        let d = tempfile::tempdir().unwrap();
        fake_windows(d.path());
        let l = hidden_libraries(&startup_commands(d.path()));
        assert_eq!(l.len(), 2, "{l:?}");
        assert!(l.iter().any(|(p, o)| p.contains("kXbQzTpa") && o.contains("tâche")));
        assert!(l.iter().any(|(p, o)| p.contains("qNxeSN") && o.contains("service")));
    }

    #[test]
    fn drive_letters() {
        let d = tempfile::tempdir().unwrap();
        fake_windows(d.path());
        let vol = |root: PathBuf, id: Option<Vec<u8>>| Volume { root, device: "/dev/x".into(), size: 0, mount_id: id, letter: None, has_windows: false };
        // Même partition que dans la ruche d'essai : C:.
        let c = [b"DMIO:ID:".as_slice(), &[0x11; 16]].concat();
        let mut v = vec![vol(d.path().join("autre"), None), vol(d.path().into(), Some(c))];
        assert!(assign_letters(&mut v).is_some());
        assert_eq!((v[0].letter, v[1].letter), (None, Some('C')));
        assert_eq!(v[1].windows_path(&d.path().join("Users/a.exe")).as_deref(), Some(r"C:\Users\a.exe"));
        assert_eq!(v[0].windows_path(&d.path().join("autre/a")), None);
        // Identité inconnue (disque cloné) : le volume de Windows reste C:.
        let mut v = vec![vol(d.path().into(), None)];
        assign_letters(&mut v);
        assert_eq!(v[0].letter, Some('C'));
    }

    #[test]
    fn case_and_hibernation() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("WINDOWS/system32")).unwrap();
        assert!(find(d.path(), "Windows/System32").is_some());
        assert!(find(d.path(), "Windows/../..").is_none());
        assert!(!hibernated(d.path()));
        std::fs::write(d.path().join("hiberfil.sys"), [0u8; 64]).unwrap();
        assert!(!hibernated(d.path()), "réveillé normalement");
        std::fs::write(d.path().join("hiberfil.sys"), b"HIBR....").unwrap();
        assert!(hibernated(d.path()));
    }
}
