//! Fichiers « en ligne seulement » : OneDrive et autres espaces en ligne, ou
//! téléphone affiché dans l'Explorateur (dossier `CrossDevice` du profil).
//!
//! Leur contenu n'est pas sur le disque : les lire oblige Windows à les
//! télécharger. Nguba ne les lit donc pas. Ils sont analysés quand ils arrivent
//! sur l'ordinateur.
//!
//! Seuls les attributs que Windows réserve à son noyau sont pris en compte.
//! `FILE_ATTRIBUTE_OFFLINE` ne l'est pas : n'importe quel programme peut le
//! poser (`attrib +o`), un virus s'en servirait pour ne pas être analysé.

use std::fs::Metadata;

/// Vrai si lire ce fichier déclencherait un téléchargement.
#[cfg(windows)]
pub fn is_online_only(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN};
    meta.file_attributes() & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0
}

#[cfg(not(windows))]
pub fn is_online_only(_meta: &Metadata) -> bool {
    false
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::{Engine, ScanEvent, SkipReason};
    use std::path::Path;
    use windows_sys::Win32::Storage::CloudFilters::*;
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, FILE_BASIC_INFO};

    fn wide(p: &Path) -> Vec<u16> {
        p.to_string_lossy().encode_utf16().chain([0]).collect()
    }

    /// Un vrai fichier en ligne, créé par l'interface de Windows qu'utilise
    /// OneDrive. Personne n'est là pour fournir son contenu : s'il était lu,
    /// l'analyse donnerait une erreur.
    #[test]
    fn a_real_cloud_file_is_not_read() {
        let d = tempfile::tempdir().unwrap();
        let root = wide(d.path());
        let (name, version, file) = (wide(Path::new("NgubaTest")), wide(Path::new("1")), wide(Path::new("photo.jpg")));
        // SAFETY : chaînes terminées par 0 et structures vivantes pendant les appels.
        unsafe {
            let mut reg: CF_SYNC_REGISTRATION = std::mem::zeroed();
            reg.StructSize = std::mem::size_of::<CF_SYNC_REGISTRATION>() as u32;
            reg.ProviderName = name.as_ptr();
            reg.ProviderVersion = version.as_ptr();
            let mut pol: CF_SYNC_POLICIES = std::mem::zeroed();
            pol.StructSize = std::mem::size_of::<CF_SYNC_POLICIES>() as u32;
            pol.Hydration.Primary = CF_HYDRATION_POLICY_FULL;
            pol.Population.Primary = CF_POPULATION_POLICY_ALWAYS_FULL;
            assert_eq!(CfRegisterSyncRoot(root.as_ptr(), &reg, &pol, CF_REGISTER_FLAG_NONE), 0);
            let id = [1u8; 4];
            let mut ph: CF_PLACEHOLDER_CREATE_INFO = std::mem::zeroed();
            ph.RelativeFileName = file.as_ptr();
            let mut basic: FILE_BASIC_INFO = std::mem::zeroed();
            basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
            ph.FsMetadata = CF_FS_METADATA { BasicInfo: basic, FileSize: 5000 };
            ph.FileIdentity = id.as_ptr() as _;
            ph.FileIdentityLength = id.len() as u32;
            ph.Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
            let mut done = 0;
            assert_eq!(CfCreatePlaceholders(root.as_ptr(), &mut ph, 1, CF_CREATE_FLAG_NONE, &mut done), 0);
        }
        std::fs::write(d.path().join("local.txt"), b"bonjour").unwrap();
        let engine = Engine::new().unwrap();
        let (mut online, mut scanned) = (0, 0);
        engine.scan_path(d.path(), |e| match e {
            ScanEvent::Skipped { why: SkipReason::OnlineOnly, path, .. } => {
                assert!(path.ends_with("photo.jpg"));
                online += 1;
            }
            ScanEvent::Scanned(_) => scanned += 1,
            other => panic!("{other:?}"),
        });
        unsafe { CfUnregisterSyncRoot(root.as_ptr()) };
        assert_eq!((online, scanned), (1, 1));
    }

    /// `attrib +o` ne doit pas permettre d'échapper à l'analyse.
    #[test]
    fn the_offline_attribute_does_not_hide_a_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a.txt");
        std::fs::write(&f, b"bonjour").unwrap();
        assert!(std::process::Command::new("attrib").arg("+o").arg(&f).status().unwrap().success());
        assert!(!is_online_only(&std::fs::metadata(&f).unwrap()));
        assert!(matches!(Engine::new().unwrap().scan_file(&f), ScanEvent::Scanned(_)));
    }
}
