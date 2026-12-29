//! Propriétaire d'un fichier : administrateur (ou Windows), ou simple compte.

use std::path::Path;

/// Le fichier appartient-il aux administrateurs ou à Windows ? En cas de doute, non.
#[cfg(windows)]
pub fn is_admin_owned(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY : `name` finit par un zéro ; `owner` pointe dans `sd`, libéré après usage.
    unsafe {
        let r = GetNamedSecurityInfoW(name.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd);
        let ok = r == 0 && !owner.is_null() && (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0 || IsWellKnownSid(owner, WinLocalSystemSid) != 0);
        if !sd.is_null() {
            LocalFree(sd);
        }
        ok
    }
}
#[cfg(not(windows))]
pub fn is_admin_owned(_path: &Path) -> bool {
    false
}

/// Version d'un programme, par exemple « 1.4.0.0 ».
#[cfg(windows)]
pub fn file_version(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO};
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY : `buf` a la taille demandée par Windows ; `info` pointe dans `buf`, copié avant sa libération.
    unsafe {
        let len = GetFileVersionInfoSizeW(name.as_ptr(), std::ptr::null_mut());
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        if GetFileVersionInfoW(name.as_ptr(), 0, len, buf.as_mut_ptr().cast()) == 0 {
            return None;
        }
        let root = [b'\\' as u16, 0];
        let mut info: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut size = 0u32;
        if VerQueryValueW(buf.as_ptr().cast(), root.as_ptr(), &mut info, &mut size) == 0 || (size as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
            return None;
        }
        let i = info.cast::<VS_FIXEDFILEINFO>().read_unaligned();
        Some(format!("{}.{}.{}.{}", i.dwFileVersionMS >> 16, i.dwFileVersionMS & 0xffff, i.dwFileVersionLS >> 16, i.dwFileVersionLS & 0xffff))
    }
}
#[cfg(not(windows))]
pub fn file_version(_path: &Path) -> Option<String> {
    None
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn owner_and_version_are_read() {
        let explorer = Path::new(r"C:\Windows\explorer.exe");
        // Pour ses propres fichiers, Windows annonce « 6.2 » aux programmes sans manifeste : seul le numéro de build est sûr.
        let v = file_version(explorer).unwrap_or_default();
        let parts: Vec<u32> = v.split('.').filter_map(|p| p.parse().ok()).collect();
        assert!(parts.len() == 4 && parts[2] >= 10_000, "{v}");
        assert!(is_admin_owned(Path::new(r"C:\Windows\System32\config")) || is_admin_owned(Path::new(r"C:\Users")));
        assert!(!is_admin_owned(Path::new(r"C:\absent.txt")) && file_version(Path::new(r"C:\absent.exe")).is_none());
    }
}
