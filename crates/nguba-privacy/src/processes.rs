//! Programmes en cours d'exécution : qui les a lancés, avec quelle commande, et
//! comment les arrêter sans mettre Windows en danger.

use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    /// Nom court (toujours lisible).
    pub name: String,
    /// Chemin complet, absent si le programme appartient à un autre compte.
    pub image: Option<String>,
    /// Commande exacte (vide si illisible sans droits administrateur).
    pub command: String,
    pub parent_pid: u32,
    /// Programme qui l'a lancé, s'il tourne encore.
    pub parent: Option<String>,
}

fn same_file(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.trim_matches('"').replace('/', "\\").to_lowercase();
    !a.is_empty() && norm(a) == norm(b)
}

impl Process {
    /// Ce processus exécute-t-il `file`, directement ou comme bibliothèque
    /// chargée par rundll32 ou regsvr32 ?
    pub fn runs(&self, file: &str) -> bool {
        self.image.as_deref().is_some_and(|i| same_file(i, file)) || self.library().is_some_and(|l| same_file(&l, file))
    }

    /// Bibliothèque que ce processus de Windows exécute pour un autre.
    pub fn library(&self) -> Option<String> {
        nguba_behavior::exploit::hosted_library(&self.command).map(|(p, _)| p)
    }
}

#[cfg(windows)]
pub use win::{allow_stopping_others, command_line, is_windows_critical, kill, kill_image, list, process_image};

#[cfg(not(windows))]
pub fn list() -> Vec<Process> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn kill(_pid: u32) -> Result<(), String> {
    Err("Windows uniquement".into())
}

#[cfg(not(windows))]
pub fn allow_stopping_others() {}

#[cfg(windows)]
mod win {
    use super::*;
    use std::path::PathBuf;

    /// Chemin de l'exécutable d'un processus.
    pub fn process_image(pid: u32) -> Option<PathBuf> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
        // SAFETY: handle vérifié puis fermé ; tampon de taille correcte.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            // Longueur maximale d'un chemin : un programme ne doit pas pouvoir se cacher
            // dans un dossier très profond.
            let mut buf = vec![0u16; 32_768];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            (ok != 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
        }
    }

    /// Ligne de commande d'un processus (vide s'il est déjà terminé ou protégé).
    pub fn command_line(pid: u32) -> String {
        use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
        use windows_sys::Win32::Foundation::{CloseHandle, UNICODE_STRING};
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        // SAFETY: handle vérifié puis fermé ; le tampon reçoit une UNICODE_STRING
        // suivie de son texte, dont on vérifie la longueur avant lecture.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return String::new();
            }
            let mut buf = vec![0u8; 8192];
            let mut len = 0u32;
            let mut st = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), buf.len() as u32, &mut len);
            if st < 0 && len as usize > buf.len() && len < 1 << 20 {
                buf = vec![0u8; len as usize];
                st = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), buf.len() as u32, &mut len);
            }
            CloseHandle(h);
            if st < 0 || buf.len() < std::mem::size_of::<UNICODE_STRING>() {
                return String::new();
            }
            let us = std::ptr::read_unaligned(buf.as_ptr() as *const UNICODE_STRING);
            let n = us.Length as usize / 2;
            let base = buf.as_ptr() as usize;
            let p = us.Buffer as usize;
            if us.Buffer.is_null() || p < base || p + n * 2 > base + buf.len() {
                return String::new();
            }
            let s = std::slice::from_raw_parts(us.Buffer, n);
            String::from_utf16_lossy(s)
        }
    }

    /// Tous les processus, sauf le noyau.
    pub fn list() -> Vec<Process> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
        let mut raw: Vec<(u32, u32, String)> = Vec::new();
        // SAFETY: structure initialisée avec sa taille, handle vérifié puis fermé.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return Vec::new();
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut e) != 0;
            while ok {
                let n = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
                if e.th32ProcessID > 4 {
                    raw.push((e.th32ProcessID, e.th32ParentProcessID, String::from_utf16_lossy(&e.szExeFile[..n])));
                }
                ok = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
        }
        let names: std::collections::HashMap<u32, String> = raw.iter().map(|(p, _, n)| (*p, n.clone())).collect();
        raw.into_iter()
            .map(|(pid, parent_pid, name)| Process {
                pid,
                name,
                image: process_image(pid).map(|p| p.to_string_lossy().into_owned()),
                command: command_line(pid),
                parent_pid,
                parent: names.get(&parent_pid).cloned(),
            })
            .collect()
    }

    /// Demande à Windows le droit d'agir sur les programmes des autres comptes
    /// (SYSTEM...), comme `taskkill` lancé en administrateur. Sans effet sinon.
    pub fn allow_stopping_others() {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID};
        use windows_sys::Win32::Security::{AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let name: Vec<u16> = "SeDebugPrivilege".encode_utf16().chain([0]).collect();
        // SAFETY: jeton de notre propre processus, fermé à la fin ; structures valides.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) == 0 {
                return;
            }
            let mut luid = LUID { LowPart: 0, HighPart: 0 };
            if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) != 0 {
                let tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
                AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
            }
            CloseHandle(token);
        }
    }

    /// Processus marqué « critique » par Windows : le tuer provoque un écran bleu
    /// (CRITICAL_PROCESS_DIED). Inconnu (accès refusé...) = considéré critique.
    pub fn is_windows_critical(pid: u32) -> bool {
        use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBreakOnTermination};
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION};
        if pid <= 4 {
            return true;
        }
        // SAFETY: handle vérifié puis fermé ; tampon de 4 octets attendu par l'API.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
            if h.is_null() {
                return true;
            }
            let mut flag: u32 = 0;
            let mut len = 0u32;
            let st = NtQueryInformationProcess(h, ProcessBreakOnTermination, (&mut flag as *mut u32).cast(), 4, &mut len);
            CloseHandle(h);
            st < 0 || flag != 0
        }
    }

    /// Le processus n'existe plus (les commandes comme `reg` durent quelques millisecondes).
    fn has_exited(pid: u32) -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
        // SAFETY: handle vérifié puis fermé.
        unsafe {
            let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if h.is_null() {
                return GetLastError() == ERROR_INVALID_PARAMETER;
            }
            let done = WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
            CloseHandle(h);
            done
        }
    }

    /// Comme [`kill`], si ce numéro désigne toujours le programme visé : Windows
    /// redonne vite le numéro d'un programme terminé à un autre.
    pub fn kill_image(pid: u32, image: &str) -> Result<(), String> {
        let base = |p: &str| p.rsplit(['\\', '/']).next().unwrap_or(p).to_lowercase();
        if let Some(now) = process_image(pid).filter(|_| !image.is_empty()) {
            if base(&now.to_string_lossy()) != base(image) {
                return Err("déjà terminé".into());
            }
        }
        kill(pid)
    }

    pub fn kill(pid: u32) -> Result<(), String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_TERMINATE, PROCESS_SYNCHRONIZE};
        // Garde-fou absolu : jamais d'arrêt d'un processus vital de Windows, qui
        // ferait planter tout l'ordinateur (écran bleu puis redémarrage).
        if has_exited(pid) {
            return Err("déjà terminé".into());
        }
        if pid == std::process::id() || is_windows_critical(pid) {
            return Err("processus vital de Windows : non arrêté (cela ferait planter l'ordinateur)".into());
        }
        // SAFETY: handle vérifié puis fermé.
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
            if h.is_null() {
                return Err("processus introuvable ou protégé".into());
            }
            let ok = TerminateProcess(h, 0xC0DE);
            WaitForSingleObject(h, 3000);
            CloseHandle(h);
            if ok == 0 { Err("arrêt refusé".into()) } else { Ok(()) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_library_is_found_behind_rundll32() {
        let p = Process {
            pid: 3028,
            name: "rundll32.exe".into(),
            image: Some(r"C:\Windows\System32\rundll32.exe".into()),
            command: r#""C:\Windows\system32\rundll32.exe" "C:\Program Files (x86)\qNxeSN\qNxeSN.dll",qNxeSN"#.into(),
            parent_pid: 2236,
            parent: Some("svchost.exe".into()),
        };
        assert!(p.runs(r"c:\program files (x86)\qnxesn\QNXESN.DLL"));
        assert!(p.runs(r"C:\Windows\System32\rundll32.exe"));
        assert!(!p.runs(r"C:\Windows\System32\svchost.exe"));
        assert!(!p.runs(""));
    }
}
