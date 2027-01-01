//! Où sont vraiment le Bureau, les Documents, les Images… d'un compte ?
//!
//! OneDrive propose, dès l'installation de Windows 11, de « sauvegarder » ces
//! dossiers : ils déménagent alors de `C:\Users\Ali\Documents` vers
//! `C:\Users\Ali\OneDrive\Documents`. L'utilisateur peut aussi les placer sur un
//! autre disque. Surveiller seulement l'ancien emplacement laisserait ses
//! fichiers sans protection contre les rançongiciels et sans copie de secours.

use std::path::{Path, PathBuf};

/// Dossier, valeur du registre qui donne sa place, noms possibles dans OneDrive.
const KNOWN: &[(&str, &str, &[&str])] = &[
    ("Desktop", "Desktop", &["Desktop", "Bureau"]),
    ("Documents", "Personal", &["Documents"]),
    ("Pictures", "My Pictures", &["Pictures", "Images"]),
    ("Music", "My Music", &["Music", "Musique"]),
    ("Videos", "My Video", &["Videos", "Vidéos"]),
    ("Downloads", "{374DE290-123F-4565-9164-39C4925E467B}", &["Downloads", "Téléchargements"]),
];

/// Autres emplacements existants du dossier `sub` du compte `home`.
pub fn moved(home: &Path, sub: &str) -> Vec<PathBuf> {
    let Some((_, value, names)) = KNOWN.iter().find(|(s, ..)| *s == sub) else { return Vec::new() };
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if p.is_dir() && !out.contains(&p) && p != home.join(sub) {
            out.push(p);
        }
    };
    if let Some(p) = registry_place(home, value).filter(|p| allowed(&p.to_string_lossy(), &home.to_string_lossy(), &fixed_drives())) {
        add(p);
    }
    // Compte fermé (registre illisible), ou plusieurs OneDrive (personnel, travail).
    for e in std::fs::read_dir(home).into_iter().flatten().flatten() {
        if is_onedrive(&e.file_name().to_string_lossy()) && e.file_type().is_ok_and(|t| t.is_dir()) {
            names.iter().for_each(|n| add(e.path().join(n)));
        }
    }
    out
}

/// Emplacements déplacés d'un dossier déjà connu, comme `C:\Users\Ali\Desktop`.
pub fn moved_from(known: &Path) -> Vec<PathBuf> {
    match (known.parent(), known.file_name().and_then(|n| n.to_str())) {
        (Some(home), Some(sub)) => KNOWN.iter().find(|(s, ..)| s.eq_ignore_ascii_case(sub)).map(|(s, ..)| moved(home, s)).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// « OneDrive », « OneDrive - Entreprise ».
fn is_onedrive(name: &str) -> bool {
    let l = name.to_lowercase();
    l == "onedrive" || l.starts_with("onedrive - ") || l == "onedrive - personal"
}

/// Dossier synchronisé : on n'y dépose pas nos fichiers témoins, qui
/// apparaîtraient sur le téléphone et sur le site de l'utilisateur.
pub fn is_synced(path: &Path) -> bool {
    path.components().any(|c| is_onedrive(&c.as_os_str().to_string_lossy()))
}

/// Cette valeur est écrite par l'utilisateur, et c'est le service, avec tous les
/// droits, qui s'en sert : jamais de partage réseau (il y enverrait ses
/// identifiants), de disque entier, ni de dossier de Windows ou d'un autre compte.
fn allowed(path: &str, home: &str, drives: &[char]) -> bool {
    let p = path.replace('/', "\\").to_lowercase();
    let b = p.as_bytes();
    if b.len() < 4 || b[1] != b':' || b[2] != b'\\' || !drives.contains(&(b[0] as char)) {
        return false;
    }
    let parts: Vec<&str> = p[3..].split('\\').filter(|x| !x.is_empty()).collect();
    if parts.is_empty() || parts.iter().any(|x| matches!(*x, "." | "..") || x.contains([':', '%', '~'])) {
        return false;
    }
    if parts[0] == "users" {
        return p.starts_with(&format!("{}\\", home.to_lowercase().trim_end_matches('\\')));
    }
    !matches!(parts[0], "windows" | "program files" | "program files (x86)" | "programdata" | "system volume information" | "$recycle.bin" | "recovery")
}

fn fixed_drives() -> Vec<char> {
    use crate::targets::{drives, DriveKind};
    drives().iter().filter(|d| d.kind == DriveKind::Fixed).filter_map(|d| d.root.to_string_lossy().to_lowercase().chars().next()).collect()
}

/// Place écrite dans le registre du compte, s'il a une session ouverte.
#[cfg(windows)]
fn registry_place(home: &Path, value: &str) -> Option<PathBuf> {
    use crate::targets::{string_value, subkeys};
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, HKEY_USERS};
    const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let want = home.to_string_lossy().to_lowercase();
    let sid = subkeys(HKEY_LOCAL_MACHINE, PROFILES)
        .into_iter()
        .filter(|s| s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-"))
        .find(|s| string_value(HKEY_LOCAL_MACHINE, &format!(r"{PROFILES}\{s}"), "ProfileImagePath").is_some_and(|p| p.to_lowercase() == want))?;
    let raw = string_value(HKEY_USERS, &format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"), value)?;
    // `%USERPROFILE%` est celui de ce compte, pas celui du service.
    const VAR: &str = "%USERPROFILE%";
    Some(match raw.get(..VAR.len()) {
        Some(v) if v.eq_ignore_ascii_case(VAR) => PathBuf::from(format!("{}{}", home.to_string_lossy(), &raw[VAR.len()..])),
        _ => PathBuf::from(raw),
    })
}

#[cfg(not(windows))]
fn registry_place(_home: &Path, _value: &str) -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_moved_by_onedrive() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("Ali");
        for p in ["Documents", "OneDrive/Documents", "OneDrive/Bureau", "OneDrive - Ma Société/Images", "OneDriveTemp/Documents"] {
            std::fs::create_dir_all(home.join(p)).unwrap();
        }
        assert_eq!(moved(&home, "Documents"), [home.join("OneDrive/Documents")]);
        assert_eq!(moved_from(&home.join("Desktop")), [home.join("OneDrive/Bureau")]);
        assert_eq!(moved(&home, "Pictures"), [home.join("OneDrive - Ma Société/Images")]);
        assert!(moved(&home, "Music").is_empty() && moved_from(&home.join("autre")).is_empty());
        assert!(is_synced(&home.join("OneDrive/Bureau")) && !is_synced(&home.join("Documents")));
    }

    #[test]
    fn a_user_cannot_send_the_service_anywhere() {
        let ok = |p: &str| allowed(p, r"C:\Users\Ali", &['c', 'd']);
        for p in [r"D:\Documents", r"C:\Users\Ali\OneDrive\Documents", r"c:\users\ali\Bureau", r"D:\Perso\Mes documents"] {
            assert!(ok(p), "{p}");
        }
        for p in [r"\\serveur\partage", r"\\?\C:\x", r"C:\", "D:", r"Z:\x", r"C:\Windows\System32", r"C:\Users\Awa\Documents", r"C:\Users\Ali", r"C:\Users\Ali\..\Awa\x",
            r"C:\ProgramData\Nguba", r"C:\PROGRA~1\x", r"%TEMP%\x", "", r"C:\Users\Alice\x"] {
            assert!(!ok(p), "{p}");
        }
    }
}
