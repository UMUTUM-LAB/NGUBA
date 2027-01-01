//! Environnement de confiance des programmes de Nguba.
//!
//! Sous Windows, un programme lancé en administrateur reçoit aussi les variables
//! d'environnement de l'utilisateur, que n'importe quel programme de sa session
//! peut changer sans aucun droit. Une fausse variable `ProgramData` ou
//! `ProgramFiles` ferait lire ou installer Nguba dans un dossier choisi par un
//! virus, et d'autres font charger une bibliothèque par PowerShell. Au tout début
//! de chaque programme, [`apply`] remet donc les emplacements donnés par Windows
//! et retire les variables dangereuses, aussi pour les outils lancés ensuite.

/// Variables qui font charger du code dans PowerShell ou un programme .NET.
pub const DANGEROUS: &[&str] = &[
    "COR_ENABLE_PROFILING",
    "COR_PROFILER",
    "COR_PROFILER_PATH",
    "COR_PROFILER_PATH_32",
    "COR_PROFILER_PATH_64",
    "CORECLR_ENABLE_PROFILING",
    "CORECLR_PROFILER",
    "CORECLR_PROFILER_PATH",
    "CORECLR_PROFILER_PATH_32",
    "CORECLR_PROFILER_PATH_64",
    "DOTNET_STARTUP_HOOKS",
    "DOTNET_ADDITIONAL_DEPS",
    "COMPLUS_Version",
    "COMPLUS_InstallRoot",
    "PSModulePath",
    "__COMPAT_LAYER",
];

/// Chemin complet d'un outil de Windows. Avec son seul nom, Windows le cherche
/// d'abord à côté de Nguba : avec la version portable, un faux `netsh.exe`
/// téléchargé dans le même dossier aurait été lancé en administrateur.
pub fn system_tool(name: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let root = std::path::PathBuf::from(root);
    if name == "explorer.exe" { root.join(name) } else { root.join("System32").join(name) }
}

/// Ancien tirage au sort de Windows (`SystemFunction036`), remplacé par un refus.
///
/// La bibliothèque getrandom 0.2 l'importe comme repli, alors que `BCryptGenRandom`
/// suffit toujours. Mais advapi32 le renvoie vers cryptbase, que Windows cherche
/// d'abord à côté du programme, avant même la première ligne de `main` : un faux
/// `cryptbase.dll` téléchargé avec la version portable était chargé. Ce nom, défini
/// ici, n'est plus demandé à Windows. Sans repli, getrandom signale une erreur.
#[cfg(windows)]
mod no_cryptbase {
    unsafe extern "system" fn refuse(_buffer: *mut core::ffi::c_void, _len: u32) -> u8 {
        0
    }
    #[used]
    #[export_name = "__imp_SystemFunction036"]
    static IMPORT: unsafe extern "system" fn(*mut core::ffi::c_void, u32) -> u8 = refuse;
}

/// À appeler en première ligne de `main`, avant tout autre fil.
#[cfg(not(windows))]
pub fn apply() {}

/// À appeler en première ligne de `main`, avant tout autre fil.
#[cfg(windows)]
pub fn apply() {
    use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
    // Avant tout : une fausse bibliothèque posée à côté du programme n'est jamais chargée.
    // SAFETY : simple réglage du processus.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    for v in DANGEROUS {
        std::env::remove_var(v);
    }
    for (name, value) in real() {
        std::env::set_var(name, value);
    }
}

/// Remplace `%SystemDrive%` et `%SystemRoot%` par leurs vraies valeurs, sans lire l'environnement.
#[cfg_attr(not(windows), allow(dead_code))]
fn expand(raw: &str, windows: &str) -> Option<String> {
    let drive = windows.get(..2)?;
    let mut s = raw.to_string();
    for (var, val) in [("%systemdrive%", drive), ("%systemroot%", windows)] {
        // Toujours au début ; majuscules et minuscules se valent.
        if s.get(..var.len()).is_some_and(|d| d.eq_ignore_ascii_case(var)) {
            s = format!("{val}{}", &s[var.len()..]);
        }
    }
    (!s.contains('%') && s.as_bytes().get(1) == Some(&b':')).then_some(s)
}

/// Emplacements lus auprès du noyau et dans la partie du registre réservée aux administrateurs.
#[cfg(windows)]
fn real() -> Vec<(&'static str, String)> {
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 512];
    // SAFETY : tampon de la taille annoncée.
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n < 3 || n >= buf.len() {
        return Vec::new();
    }
    let windows = String::from_utf16_lossy(&buf[..n]);
    let mut v = vec![
        ("SystemDrive", windows[..2].to_string()),
        ("ComSpec", format!(r"{windows}\System32\cmd.exe")),
        ("SystemRoot", windows.clone()),
        ("windir", windows.clone()),
    ];
    const VERSION: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
    const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    for (key, value, names) in [
        (PROFILES, "ProgramData", &["ProgramData", "ALLUSERSPROFILE"][..]),
        (VERSION, "ProgramFilesDir", &["ProgramFiles", "ProgramW6432"]),
        (VERSION, "ProgramFilesDir (x86)", &["ProgramFiles(x86)"]),
        (VERSION, "CommonFilesDir", &["CommonProgramFiles", "CommonProgramW6432"]),
        (VERSION, "CommonFilesDir (x86)", &["CommonProgramFiles(x86)"]),
    ] {
        if let Some(p) = registry(key, value).and_then(|r| expand(&r, &windows)) {
            v.extend(names.iter().map(|n| (*n, p.clone())));
        }
    }
    v
}

/// Texte d'une valeur de HKLM (vue 64 bits), variables non remplacées.
#[cfg(windows)]
fn registry(key: &str, value: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY};
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (k, v) = (w(key), w(value));
    let mut buf = [0u16; 1024];
    let mut size = std::mem::size_of_val(&buf) as u32;
    // SAFETY : chaînes terminées par zéro, tampon et taille cohérents.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut _,
            &mut size,
        )
    };
    let n = size as usize / 2;
    (r == 0 && n > 1).then(|| String::from_utf16_lossy(&buf[..n - 1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_locations() {
        assert_eq!(expand(r"%SystemDrive%\ProgramData", r"D:\Windows").as_deref(), Some(r"D:\ProgramData"));
        assert_eq!(expand(r"C:\Program Files", r"C:\Windows").as_deref(), Some(r"C:\Program Files"));
        assert_eq!(expand(r"%USERPROFILE%\x", r"C:\Windows"), None);
        assert_eq!(expand("relatif", r"C:\Windows"), None);
    }

    /// A-23 : les variables de l'utilisateur ne déplacent plus les dossiers de Nguba.
    #[cfg(windows)]
    #[test]
    fn user_variables_are_ignored() {
        let v = real();
        let get = |n: &str| v.iter().find(|x| x.0 == n).map(|x| x.1.to_lowercase()).unwrap_or_default();
        for n in ["ProgramData", "ProgramFiles", "ProgramFiles(x86)", "SystemRoot", "SystemDrive"] {
            assert_eq!(get(n), std::env::var(n).unwrap().to_lowercase(), "{n}");
        }
    }
}
