//! Que faut-il analyser ? Analyse rapide (là où les logiciels malveillants
//! s'installent et se lancent), analyse complète (tous les disques fixes) et
//! détection des disques branchés (clés USB, disques externes, images montées).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Type d'analyse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Quick,
    Full,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "quick" | "rapide" => Some(Self::Quick),
            "full" | "complete" | "complète" => Some(Self::Full),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Full => "full",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Quick => "analyse rapide",
            Self::Full => "analyse complète",
        }
    }
}

/// Cibles de l'analyse rapide.
///
/// - Téléchargements, Bureau, Documents, Temp et dossiers Démarrage de chaque
///   utilisateur (de l'utilisateur courant seulement si `all_users` est faux) ;
/// - Temp de Windows et dossier Démarrage commun ;
/// - les programmes lancés au démarrage (clés Run du registre) ;
/// - les programmes en cours d'exécution.
pub fn quick(all_users: bool) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let homes: Vec<PathBuf> = if all_users {
        user_homes()
    } else {
        std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).into_iter().collect()
    };
    for home in homes {
        for sub in [
            "Downloads",
            "Desktop",
            "Documents",
            "AppData\\Local\\Temp",
            "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        ] {
            dirs.push(home.join(sub));
            dirs.extend(crate::places::moved(&home, sub));
        }
    }
    if let Some(win) = std::env::var_os("SystemRoot") {
        dirs.push(PathBuf::from(win).join("Temp"));
    }
    if let Some(pd) = std::env::var_os("ProgramData") {
        dirs.push(PathBuf::from(pd).join("Microsoft\\Windows\\Start Menu\\Programs\\StartUp"));
    }
    let mut out: Vec<PathBuf> = dirs.into_iter().filter(|p| p.is_dir()).collect();
    let mut files: Vec<PathBuf> = autorun_files().into_iter().chain(running_images()).filter(|p| p.is_file()).collect();
    files.sort();
    files.dedup();
    // Un programme déjà couvert par un dossier de la liste n'est pas ajouté deux fois.
    files.retain(|f| !out.iter().any(|d| f.starts_with(d)));
    out.extend(files);
    out
}

/// Cibles de l'analyse complète : la racine de chaque disque fixe.
pub fn full() -> Vec<PathBuf> {
    drives().into_iter().filter(|d| d.kind == DriveKind::Fixed).map(|d| d.root).collect()
}

/// Dossiers personnels de tous les utilisateurs (`C:\Users\*`).
pub fn user_homes() -> Vec<PathBuf> {
    let users = std::env::var_os("SystemDrive")
        .map(|d| PathBuf::from(format!("{}\\Users", d.to_string_lossy())))
        .unwrap_or_else(|| PathBuf::from("C:\\Users"));
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&users) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if e.path().is_dir() && !["public", "default", "default user", "all users"].contains(&name.as_str()) {
                out.push(e.path());
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveKind {
    Fixed,
    Removable,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    pub root: PathBuf,
    pub kind: DriveKind,
}

/// Lecteurs présents (lettres A: à Z:).
#[cfg(windows)]
pub fn drives() -> Vec<Drive> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = root.encode_utf16().chain([0]).collect();
        let kind = match unsafe { GetDriveTypeW(wide.as_ptr()) } {
            DRIVE_FIXED => DriveKind::Fixed,
            DRIVE_REMOVABLE => DriveKind::Removable,
            _ => DriveKind::Other,
        };
        out.push(Drive { root: PathBuf::from(root), kind });
    }
    out
}

#[cfg(not(windows))]
pub fn drives() -> Vec<Drive> {
    vec![Drive { root: PathBuf::from("/"), kind: DriveKind::Fixed }]
}

/// Lecteurs apparus depuis `known` (clé USB, disque externe, image VHD montée...).
/// Les lecteurs réseau et CD sont ignorés. `known` est mis à jour.
pub fn new_drives(known: &mut HashSet<PathBuf>) -> Vec<Drive> {
    let now = drives();
    let present: HashSet<PathBuf> = now.iter().map(|d| d.root.clone()).collect();
    known.retain(|r| present.contains(r)); // un lecteur retiré pourra être ré-analysé
    now.into_iter()
        .filter(|d| d.kind != DriveKind::Other && known.insert(d.root.clone()))
        .collect()
}

/// Fin du programme dans une ligne sans guillemets : une extension suivie d'une
/// séparation. Un dossier nommé `photos.com` ne doit pas couper le chemin.
pub fn program_end(cmd: &str, exts: &[&str]) -> Option<usize> {
    let lower = cmd.to_ascii_lowercase();
    exts.iter()
        .flat_map(|e| lower.match_indices(e).map(move |(i, _)| i + e.len()))
        .filter(|&end| lower[end..].chars().next().is_none_or(|c| c.is_whitespace() || matches!(c, '"' | ',' | '/')))
        .min()
}

/// Extensions qui lancent du code.
const CODE: &[&str] = &[".exe", ".com", ".bat", ".cmd", ".scr", ".dll", ".ocx", ".cpl", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".msi", ".lnk"];

/// Fichiers cités par une commande de démarrage : le programme, et ce qu'il doit
/// lancer (`rundll32.exe C:\x\mal.dll,Go`, `wscript "C:\x y\mal.vbs"`).
pub fn command_files(cmd: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = command_exe(cmd).into_iter().collect();
    let cmd = expand_env(cmd);
    let quoted = cmd.split('"').enumerate().flat_map(|(i, part)| {
        // Un passage sur deux est entre guillemets ; ailleurs, les espaces séparent.
        if i % 2 == 1 { vec![part] } else { part.split_whitespace().collect() }
    });
    for t in quoted {
        let t = t.split(',').next().unwrap_or(t);
        // `-File:C:\x.ps1`, `/i:C:\x.dll`
        let Some(i) = t.find(":\\").and_then(|i| i.checked_sub(1)).filter(|&i| t.is_char_boundary(i)) else { continue };
        let t = &t[i..];
        if CODE.iter().any(|e| t.to_ascii_lowercase().ends_with(e)) {
            let p = PathBuf::from(t);
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Extrait l'exécutable d'une ligne de commande (`"C:\a b\x.exe" -arg`, `C:\x.exe /s`).
pub fn command_exe(cmd: &str) -> Option<PathBuf> {
    let cmd = cmd.trim();
    let path = if let Some(rest) = cmd.strip_prefix('"') {
        rest.split('"').next()?.to_string()
    } else {
        match program_end(cmd, &[".exe", ".com", ".bat", ".cmd", ".scr", ".dll"]) {
            Some(end) => cmd[..end].to_string(),
            None => cmd.split(' ').next()?.to_string(),
        }
    };
    let path = expand_env(&path);
    let p = PathBuf::from(&path);
    (p.is_absolute()).then_some(p)
}

#[cfg(windows)]
fn expand_env(s: &str) -> String {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    if !s.contains('%') {
        return s.to_string();
    }
    let wide: Vec<u16> = s.encode_utf16().chain([0]).collect();
    let mut buf = vec![0u16; 32_768];
    let n = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n > buf.len() {
        return s.to_string();
    }
    String::from_utf16_lossy(&buf[..n - 1])
}

#[cfg(not(windows))]
fn expand_env(s: &str) -> String {
    s.to_string()
}

/// Programmes lancés automatiquement (clés Run / RunOnce de la machine et des
/// utilisateurs connectés).
#[cfg(windows)]
pub fn autorun_files() -> Vec<PathBuf> {
    use windows_sys::Win32::System::Registry::*;
    const RUN: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    let mut keys: Vec<(HKEY, String)> = vec![
        (HKEY_LOCAL_MACHINE, RUN.into()),
        (HKEY_LOCAL_MACHINE, format!("{RUN}Once")),
        (HKEY_LOCAL_MACHINE, "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run".into()),
        (HKEY_CURRENT_USER, RUN.into()),
        (HKEY_CURRENT_USER, format!("{RUN}Once")),
    ];
    for sid in subkeys(HKEY_USERS, "") {
        // S-1-12-1 : comptes professionnels (Microsoft Entra).
        if (sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")) && !sid.ends_with("_Classes") {
            keys.push((HKEY_USERS, format!("{sid}\\{RUN}")));
            keys.push((HKEY_USERS, format!("{sid}\\{RUN}Once")));
        }
    }
    let mut out = Vec::new();
    for (root, path) in keys {
        for v in string_values(root, &path) {
            out.extend(command_files(&v));
        }
    }
    out
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

#[cfg(windows)]
pub(crate) fn subkeys(root: windows_sys::Win32::System::Registry::HKEY, path: &str) -> Vec<String> {
    use windows_sys::Win32::System::Registry::*;
    let mut out = Vec::new();
    unsafe {
        let mut h: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_READ, &mut h) != 0 {
            return out;
        }
        let mut i = 0;
        loop {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let r = RegEnumKeyExW(h, i, name.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
            if r != 0 {
                break;
            }
            out.push(String::from_utf16_lossy(&name[..len as usize]));
            i += 1;
        }
        RegCloseKey(h);
    }
    out
}

#[cfg(windows)]
pub(crate) fn string_value(root: windows_sys::Win32::System::Registry::HKEY, path: &str, name: &str) -> Option<String> {
    named_values(root, path).into_iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v)
}

#[cfg(windows)]
fn string_values(root: windows_sys::Win32::System::Registry::HKEY, path: &str) -> Vec<String> {
    named_values(root, path).into_iter().map(|(_, v)| v).collect()
}

/// Valeurs texte d'une clé. Une valeur trop longue pour le tampon est relue dans
/// un plus grand : s'arrêter là cacherait toutes les suivantes, et un programme
/// malveillant pourrait en placer une exprès devant la sienne.
#[cfg(windows)]
fn named_values(root: windows_sys::Win32::System::Registry::HKEY, path: &str) -> Vec<(String, String)> {
    use windows_sys::Win32::System::Registry::*;
    let mut out = Vec::new();
    unsafe {
        let mut h: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_READ, &mut h) != 0 {
            return out;
        }
        let mut i = 0;
        let mut size = 4096;
        loop {
            let mut name = vec![0u16; 16_384];
            let mut nlen = name.len() as u32;
            let mut data = vec![0u8; size];
            let mut dlen = data.len() as u32;
            let mut ty = 0u32;
            let r = RegEnumValueW(h, i, name.as_mut_ptr(), &mut nlen, std::ptr::null(), &mut ty, data.as_mut_ptr(), &mut dlen);
            if r == 234 && size < 1 << 20 {
                size = 1 << 20;
                continue;
            }
            size = 4096;
            if r == 234 {
                i += 1;
                continue;
            }
            if r != 0 {
                break;
            }
            i += 1;
            if ty == REG_SZ || ty == REG_EXPAND_SZ {
                let u: Vec<u16> = (0..dlen as usize / 2).map(|i| u16::from_le_bytes([data[2 * i], data[2 * i + 1]])).take_while(|&c| c != 0).collect();
                out.push((String::from_utf16_lossy(&name[..nlen as usize]), String::from_utf16_lossy(&u)));
            }
        }
        RegCloseKey(h);
    }
    out
}

#[cfg(not(windows))]
pub fn autorun_files() -> Vec<PathBuf> {
    Vec::new()
}

/// Exécutables des programmes en cours d'exécution (ceux dont le chemin est lisible).
#[cfg(windows)]
pub fn running_images() -> Vec<PathBuf> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut e) != 0;
        while ok {
            if e.th32ProcessID > 4 {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, e.th32ProcessID);
                if !h.is_null() {
                    // Longueur maximale d'un chemin : un programme ne doit pas pouvoir se cacher
                    // dans un dossier très profond.
                    let mut buf = vec![0u16; 32_768];
                    let mut len = buf.len() as u32;
                    if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
                        out.push(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])));
                    }
                    CloseHandle(h);
                }
            }
            ok = Process32NextW(snap, &mut e) != 0;
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(not(windows))]
pub fn running_images() -> Vec<PathBuf> {
    Vec::new()
}

/// Vrai si `path` est dans l'un des dossiers exclus (comparaison sans casse).
pub fn is_excluded(path: &Path, excluded: &[PathBuf]) -> bool {
    let p = path.to_string_lossy().to_lowercase();
    excluded.iter().any(|e| {
        let e = e.to_string_lossy().to_lowercase();
        let e = e.trim_end_matches(['\\', '/']);
        !e.is_empty() && (p == e || p.starts_with(&format!("{e}\\")) || p.starts_with(&format!("{e}/")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines() {
        #[cfg(windows)]
        {
            assert_eq!(command_exe(r#""C:\Program Files\App\app.exe" --min"#), Some(PathBuf::from(r"C:\Program Files\App\app.exe")));
            assert_eq!(command_exe(r"C:\Windows\system32\SecurityHealthSystray.exe"), Some(PathBuf::from(r"C:\Windows\system32\SecurityHealthSystray.exe")));
            assert_eq!(command_exe(r"C:\Tools\x.EXE /background"), Some(PathBuf::from(r"C:\Tools\x.EXE")));
        }
        assert_eq!(command_exe("rundll32"), None);
        // Un dossier nommé « photos.com » ne coupe plus le chemin.
        let end = |c: &str| program_end(c, &[".exe", ".com"]).map(|e| c[..e].to_string());
        assert_eq!(end(r"C:\photos.com\a.exe.old\mal.exe -x").as_deref(), Some(r"C:\photos.com\a.exe.old\mal.exe"));
        assert_eq!(end(r"C:\x\mal.exe,0").as_deref(), Some(r"C:\x\mal.exe"));
        // Le vrai fichier lancé par un programme de Windows est vérifié aussi.
        for (c, want) in [
            (r"rundll32.exe C:\x\mal.dll,Go", r"C:\x\mal.dll"),
            (r#"wscript "C:\x y\été.vbs" //B"#, r"C:\x y\été.vbs"),
            (r"powershell -File:C:\x.ps1", r"C:\x.ps1"),
            (r"regsvr32 /s /i:C:\x.DLL", r"C:\x.DLL"),
        ] {
            assert!(command_files(c).contains(&PathBuf::from(want)), "{c} {:?}", command_files(c));
        }
        #[cfg(not(windows))]
        assert_eq!(command_exe(r#""/opt/x y/run.sh" -d"#), Some(PathBuf::from("/opt/x y/run.sh")));
    }

    #[test]
    fn exclusions() {
        let ex = vec![PathBuf::from(r"C:\ProgramData\Nguba")];
        assert!(is_excluded(Path::new(r"c:\programdata\nguba\rules\a.yar"), &ex));
        assert!(!is_excluded(Path::new(r"C:\ProgramData\NgubaX\a"), &ex));
        assert!(is_excluded(Path::new("/data/x/y"), &[PathBuf::from("/data/x")]));
    }

    #[test]
    fn new_drives_are_reported_once() {
        let mut known = HashSet::new();
        let first = new_drives(&mut known);
        assert!(!first.is_empty());
        assert!(new_drives(&mut known).is_empty());
    }
}
