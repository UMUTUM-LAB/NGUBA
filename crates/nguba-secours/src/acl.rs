//! Droits Windows des fichiers écrits depuis Linux.
//!
//! Le pilote NTFS de Linux donne aux nouveaux fichiers des droits par défaut
//! très larges. On écrit donc nous-mêmes le descripteur de sécurité, pour que
//! la quarantaine ait les mêmes droits que si le service de Nguba l'avait
//! remplie : propriétaire SYSTEM, accès réservé à SYSTEM et aux administrateurs.

const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
const USERS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0];

const FULL: u32 = 0x001F_01FF;
const READ: u32 = 0x0012_0089;
const READ_EXECUTE: u32 = 0x0012_00A9;

#[derive(Clone, Copy, PartialEq)]
pub enum Access {
    /// SYSTEM et administrateurs seulement (contenu isolé).
    Private,
    /// Lisible par les utilisateurs (fiches, bilan).
    Readable,
    /// Dossier : lisible par les utilisateurs, droits transmis au contenu.
    Folder,
}

/// Descripteur de sécurité au format « self-relative » de Windows.
pub fn descriptor(a: Access) -> Vec<u8> {
    let inherit = if a == Access::Folder { 3 } else { 0 }; // OBJECT_INHERIT | CONTAINER_INHERIT
    let mut aces = vec![(SYSTEM, FULL), (ADMINS, FULL)];
    match a {
        Access::Private => {}
        Access::Readable => aces.push((USERS, READ)),
        Access::Folder => aces.push((USERS, READ_EXECUTE)),
    }
    let mut acl = Vec::new();
    for (sid, mask) in &aces {
        acl.extend([0u8, inherit]);
        acl.extend((8 + sid.len() as u16).to_le_bytes());
        acl.extend(mask.to_le_bytes());
        acl.extend(*sid);
    }
    let owner = 20u32;
    let group = owner + SYSTEM.len() as u32;
    let dacl = group + SYSTEM.len() as u32;
    let mut out = vec![1, 0];
    out.extend(0x9004u16.to_le_bytes()); // self-relative, DACL présente et protégée
    for v in [owner, group, 0, dacl] {
        out.extend(v.to_le_bytes());
    }
    out.extend(SYSTEM);
    out.extend(SYSTEM);
    out.extend([2, 0]);
    out.extend((8 + acl.len() as u16).to_le_bytes());
    out.extend((aces.len() as u16).to_le_bytes());
    out.extend([0, 0]);
    out.extend(acl);
    out
}

#[cfg(target_os = "linux")]
pub fn apply(path: &std::path::Path, a: Access) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let p = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    let d = descriptor(a);
    // SAFETY: chaînes terminées par zéro, tampon valide pendant l'appel.
    let r = unsafe { libc::lsetxattr(p.as_ptr(), c"system.ntfs_security".as_ptr(), d.as_ptr().cast(), d.len(), 0) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_layout() {
        let d = descriptor(Access::Private);
        assert_eq!(&d[..4], &[1, 0, 0x04, 0x90]);
        assert_eq!(&d[20..32], SYSTEM);
        let dacl = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
        assert_eq!(u16::from_le_bytes(d[dacl + 2..dacl + 4].try_into().unwrap()) as usize, d.len() - dacl);
        assert_eq!(d[dacl + 4], 2, "deux entrées");
        assert!(!d.windows(USERS.len()).any(|w| w == USERS));
        assert!(descriptor(Access::Readable).windows(USERS.len()).any(|w| w == USERS));
    }
}
