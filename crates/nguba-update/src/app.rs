//! Mise à jour de l'application elle-même.
//!
//! Le dépôt de mises à jour publie `nguba-latest.json` (signé : `nguba-latest.json.sig`,
//! même clé Ed25519 que les règles). Ce fichier donne la version et, pour chaque
//! programme, son adresse et son empreinte SHA-256 : un fichier téléchargé n'est
//! accepté que s'il correspond exactement à l'empreinte signée.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const MANIFEST: &str = "nguba-latest.json";
pub const MANIFEST_SIG: &str = "nguba-latest.json.sig";
/// Programmes qu'une mise à jour peut remplacer (rien d'autre n'est accepté).
pub const ALLOWED: &[&str] = &["nguba.exe", "nguba-service.exe", "nguba-ui.exe"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppFile {
    pub name: String,
    /// Chemin relatif au dossier des mises à jour (ou adresse complète https).
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppRelease {
    pub version: String,
    /// Date de publication (AAAA-MM-JJ).
    pub date: String,
    /// Nouveautés, en quelques lignes.
    pub notes: Vec<String>,
    pub files: Vec<AppFile>,
}

/// Compare deux versions « a.b.c » : la première est-elle plus récente ?
pub fn newer(remote: &str, current: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> { v.trim_start_matches('v').split(['.', '-']).take(3).map(|x| x.parse().unwrap_or(0)).collect() };
    parse(remote) > parse(current)
}

/// Bibliothèques absentes d'un Windows 10 ou 11 neuf. La mise à jour ne remplace
/// que les programmes d'`ALLOWED` : un exe qui en dépend ne s'ouvrirait plus.
/// (La 0.30.1 en ligne demandait `WebView2Loader.dll`.)
const NOT_IN_WINDOWS: &[&str] = &["webview2loader", "vcruntime", "msvcp", "vcomp", "concrt", "libstdc++", "libgcc", "libwinpthread", "libgomp"];

/// Refuse de publier un programme qui a besoin d'un fichier non fourni.
pub fn check_standalone(name: &str, exe: &[u8]) -> Result<(), String> {
    let pe = nguba_ml::pe::Pe::parse(exe).map_err(|_| format!("{name} : programme Windows illisible"))?;
    let dlls: Vec<String> = pe.imports().iter().map(|i| String::from_utf8_lossy(&i.dll).to_lowercase()).collect();
    if !dlls.iter().any(|d| d.starts_with("kernel32")) {
        return Err(format!("{name} : liste des bibliothèques illisible"));
    }
    check_delayed(name, exe)?;
    match dlls.iter().find(|d| NOT_IN_WINDOWS.iter().any(|n| d.starts_with(n))) {
        Some(d) => Err(format!("{name} a besoin de {d}, que la mise à jour ne fournit pas")),
        None => Ok(()),
    }
}

/// Fonctions de Windows chargées au premier usage (`/DELAYLOAD`) : chacune doit
/// être rangée dans la table de sa bibliothèque. L'éditeur de liens de Microsoft
/// s'est déjà trompé pour advapi32 : le programme se lançait, puis plantait au
/// premier appel d'une de ces fonctions.
fn check_delayed(name: &str, exe: &[u8]) -> Result<(), String> {
    let u32_at = |o: usize| exe.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let u16_at = |o: usize| exe.get(o..o + 2).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])));
    let bad = || format!("{name} : table des bibliothèques illisible");
    let pe = u32_at(0x3c).ok_or_else(bad)? as usize;
    let sections = pe + 24 + u16_at(pe + 20).ok_or_else(bad)?;
    // (adresse, taille lue dans le fichier, position dans le fichier, exécutable)
    let mut secs = Vec::new();
    for i in 0..u16_at(pe + 6).ok_or_else(bad)? {
        let o = sections + i * 40;
        let f = |d: usize| u32_at(o + d).ok_or_else(bad);
        secs.push((f(12)?, f(16)?, f(20)? as usize, f(36)? & 0x2000_0000 != 0));
    }
    let at = |rva: u32| secs.iter().find(|s| rva >= s.0 && rva - s.0 < s.1).map(|s| s.2 + (rva - s.0) as usize);
    // Programmes 64 bits seulement ; les autres n'ont pas de chargement différé chez Nguba.
    if u16_at(pe + 24) != Some(0x20b) || u32_at(pe + 24 + 108).unwrap_or(0) < 14 {
        return Ok(());
    }
    let Some(mut dir) = u32_at(pe + 24 + 112 + 13 * 8).filter(|d| *d != 0) else { return Ok(()) };
    // Par bibliothèque : (sa description, son nom, le début et la fin de sa table).
    let mut dlls = Vec::new();
    loop {
        let o = at(dir).ok_or_else(bad)?;
        let f = |d: usize| u32_at(o + d).ok_or_else(bad);
        if f(4)? == 0 {
            break;
        }
        let n = at(f(4)?).ok_or_else(bad)?;
        let dll: String = exe[n..].iter().take_while(|b| **b != 0).take(64).map(|b| char::from(*b)).collect();
        let (iat, names) = (f(12)?, at(f(16)?).ok_or_else(bad)?);
        let count = exe[names..].as_chunks::<8>().0.iter().take_while(|c| **c != [0; 8]).count() as u32;
        dlls.push((dir, dll, iat, iat + count * 8));
        dir += 32;
    }
    // Chaque appel passe par « lea rax, [case] ; jmp relais », et le relais contient
    // « lea rcx, [description] ; call chargement ».
    let mut calls = Vec::new();
    for s in secs.iter().filter(|s| s.3) {
        let code = exe.get(s.2..s.2 + s.1 as usize).ok_or_else(bad)?;
        let rel = |i: usize| u32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]]).wrapping_add(s.0 + i as u32 + 4);
        for i in 0..code.len().saturating_sub(12) {
            if code[i..i + 3] != [0x48, 0x8d, 0x05] || code[i + 7] != 0xe9 {
                continue;
            }
            let j = rel(i + 8).wrapping_sub(s.0) as usize;
            let Some(body) = j.checked_add(0x80).and_then(|e| code.get(j..e)) else { continue };
            let Some(k) = body.windows(8).position(|w| w[..3] == [0x48, 0x8d, 0x0d] && w[7] == 0xe8) else { continue };
            if j + k + 12 <= code.len() {
                calls.push((rel(i + 3), rel(j + k + 3), rel(j + k + 8)));
            }
        }
    }
    let Some(load) = calls.iter().find(|c| dlls.iter().any(|d| d.0 == c.1)).map(|c| c.2) else {
        return if dlls.is_empty() { Ok(()) } else { Err(bad()) };
    };
    for (slot, desc, _) in calls.iter().filter(|c| c.2 == load) {
        match dlls.iter().find(|d| d.0 == *desc) {
            Some(d) if *slot >= d.2 && *slot < d.3 => {}
            d => {
                let dll = d.map_or("bibliothèque inconnue", |d| d.1.as_str());
                return Err(format!("{name} : une fonction de {dll} est mal rangée et ferait planter le programme (/DELAYLOAD)"));
            }
        }
    }
    println!("{name} : {} fonctions chargées au premier usage, toutes bien rangées.", calls.iter().filter(|c| c.2 == load).count());
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Vérifie la signature et le contenu d'un manifeste.
pub fn parse_manifest(bytes: &[u8], sig: &str, public_key_hex: &str) -> Result<AppRelease, String> {
    nguba_engine::bundle::verify_detached_with(bytes, sig, public_key_hex).map_err(|e| e.to_string())?;
    let r: AppRelease = serde_json::from_slice(bytes).map_err(|e| format!("manifeste illisible : {e}"))?;
    if r.files.is_empty() || r.files.iter().any(|f| !ALLOWED.contains(&f.name.as_str()) || f.sha256.len() != 64) {
        return Err("manifeste refusé : fichiers inattendus".into());
    }
    Ok(r)
}

fn base(url: &str) -> String {
    if url.ends_with('/') { url.to_string() } else { format!("{url}/") }
}

/// Version publiée, avec son manifeste signé (gardé pour revérification).
#[derive(Debug, Clone)]
pub struct Available {
    pub release: AppRelease,
    pub manifest: Vec<u8>,
    pub sig: String,
}

/// Nouvelle version disponible ? (`None` si l'application est à jour.)
pub fn check(base_url: &str, current: &str) -> Result<Option<Available>, String> {
    let b = base(base_url);
    let sig = String::from_utf8(crate::fetch(&format!("{b}{MANIFEST_SIG}"))?).map_err(|_| "signature illisible".to_string())?;
    let manifest = crate::fetch(&format!("{b}{MANIFEST}"))?;
    let release = parse_manifest(&manifest, &sig, nguba_engine::bundle::PUBLIC_KEY_HEX)?;
    Ok(newer(&release.version, current).then_some(Available { release, manifest, sig }))
}

/// Octets de cette version déjà téléchargés dans `dir`, sur le total.
pub fn downloaded(r: &AppRelease, dir: &Path) -> (u64, u64) {
    (r.files.iter().map(|f| crate::resume::present(f, dir)).sum(), r.files.iter().map(|f| f.size).sum())
}

/// Télécharge et vérifie tous les programmes de la version dans `dir`, en
/// reprenant ce qu'un essai précédent y a laissé. `progress(octets, total)`.
pub fn download(base_url: &str, a: &Available, dir: &Path, mut progress: impl FnMut(u64, u64)) -> Result<(), String> {
    let b = base(base_url);
    let r = &a.release;
    let total = r.files.iter().map(|f| f.size).sum();
    let mut before = 0;
    for f in &r.files {
        let url = if f.url.starts_with("https://") { f.url.clone() } else { format!("{b}{}", f.url) };
        crate::resume::fetch_file(&url, f, dir, crate::resume::PAUSES, &mut |n| progress(before + n, total))?;
        before += f.size;
    }
    write_manifest(a, dir)
}

/// Efface de `root` les téléchargements des autres versions que `keep`.
pub fn remove_other_versions(root: &Path, keep: &str) {
    for e in std::fs::read_dir(root).into_iter().flatten().flatten() {
        if e.file_name() != keep && e.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Garde le manifeste signé à côté des programmes téléchargés.
pub fn write_manifest(a: &Available, dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(MANIFEST), &a.manifest).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(MANIFEST_SIG), &a.sig).map_err(|e| e.to_string())
}

/// Version préparée et vérifiée : les octets gardés en mémoire sont
/// exactement ceux dont l'empreinte a été contrôlée.
#[derive(Debug, Clone)]
pub struct Verified {
    pub release: AppRelease,
    pub files: Vec<(String, Vec<u8>)>,
}

impl Verified {
    pub fn bytes(&self, name: &str) -> Option<&[u8]> {
        self.files.iter().find(|(n, _)| n == name).map(|(_, b)| b.as_slice())
    }
}

/// Vérifie à nouveau un dossier préparé avant de l'installer en administrateur.
///
/// Le dossier est modifiable par l'utilisateur, on ne lui fait donc pas
/// confiance : signature du manifeste, version strictement plus récente que
/// `current` (pas de retour à une ancienne version signée, constat CD-05),
/// puis chaque programme est lu **une seule fois** en mémoire et son empreinte
/// est contrôlée sur ces octets. L'installation écrit ces mêmes octets : un
/// fichier remplacé après la vérification n'est jamais relu (constat CD-01).
pub fn verify_staged(dir: &Path, public_key_hex: &str, current: &str) -> Result<Verified, String> {
    let read = |n: &str| nguba_engine::safefs::read_verified(&dir.join(n)).map_err(|e| format!("{n} : {e}"));
    let manifest = read(MANIFEST)?;
    let sig = String::from_utf8(read(MANIFEST_SIG)?).map_err(|_| "signature illisible".to_string())?;
    let r = parse_manifest(&manifest, &sig, public_key_hex)?;
    if !newer(&r.version, current) {
        return Err(format!(
            "version {} refusée : elle n'est pas plus récente que la version installée ({current})",
            r.version
        ));
    }
    let mut files = Vec::new();
    for f in &r.files {
        if !ALLOWED.contains(&f.name.as_str()) {
            return Err(format!("{} : fichier non autorisé", f.name));
        }
        let bytes = read(&f.name)?;
        if sha256_hex(&bytes) != f.sha256.to_lowercase() {
            return Err(format!("{} : fichier modifié depuis le téléchargement", f.name));
        }
        files.push((f.name.clone(), bytes));
    }
    Ok(Verified { release: r, files })
}

/// Installe les programmes vérifiés dans `install_dir`, à partir des octets
/// en mémoire. Un programme en cours d'exécution (l'interface) est d'abord
/// renommé en `.old` : Windows le permet. Si un seul programme ne peut pas être
/// remplacé, tous reviennent à l'ancienne version : jamais de mélange.
pub fn install_files(v: &Verified, install_dir: &Path) -> Result<Vec<String>, String> {
    let mut done: Vec<String> = Vec::new();
    for (name, bytes) in &v.files {
        if let Err(e) = install_one(install_dir, name, bytes) {
            for n in &done {
                let (dst, old) = (install_dir.join(n), install_dir.join(format!("{n}.old")));
                if std::fs::symlink_metadata(&old).is_ok() {
                    let _ = std::fs::remove_file(&dst);
                    let _ = std::fs::rename(&old, &dst);
                }
            }
            return Err(e);
        }
        done.push(name.clone());
    }
    Ok(done)
}

fn install_one(install_dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let dst = install_dir.join(name);
    let old = install_dir.join(format!("{name}.old"));
    nguba_engine::safefs::check_no_links(&dst).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&old);
    if std::fs::symlink_metadata(&dst).is_ok() {
        std::fs::rename(&dst, &old).map_err(|e| format!("{} : {e}", dst.display()))?;
    }
    nguba_engine::safefs::write_verified(&dst, bytes, false).map_err(|e| {
        let _ = std::fs::rename(&old, &dst); // retour arrière
        format!("{} : {e}", dst.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn release(bytes: &[u8]) -> AppRelease {
        AppRelease {
            version: "0.14.0".into(),
            date: "2026-12-09".into(),
            notes: vec!["essai".into()],
            files: vec![AppFile { name: "nguba.exe".into(), url: "app/0.14.0/nguba.exe".into(), sha256: sha256_hex(bytes), size: bytes.len() as u64 }],
        }
    }

    #[test]
    fn versions() {
        assert!(newer("0.14.0", "0.13.1"));
        assert!(newer("1.0.0", "0.99.9"));
        assert!(!newer("0.13.1", "0.13.1"));
        assert!(!newer("0.13.0", "0.13.1"));
    }

    #[test]
    fn signed_manifest_and_hash_checks() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pubhex = hex::encode(key.verifying_key().to_bytes());
        let exe = b"MZ nouveau programme";
        let m = serde_json::to_vec(&release(exe)).unwrap();
        let sig = hex::encode(key.sign(&m).to_bytes());
        let r = parse_manifest(&m, &sig, &pubhex).unwrap();
        let mut bad = m.clone();
        bad[5] ^= 1;
        assert!(parse_manifest(&bad, &sig, &pubhex).is_err(), "manifeste modifié refusé");

        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        std::fs::create_dir_all(&staged).unwrap();
        std::fs::write(staged.join("nguba.exe"), exe).unwrap();
        write_manifest(&Available { release: r.clone(), manifest: m.clone(), sig: sig.clone() }, &staged).unwrap();
        let v = verify_staged(&staged, &pubhex, "0.13.1").unwrap();

        let inst = d.path().join("inst");
        std::fs::create_dir_all(&inst).unwrap();
        std::fs::write(inst.join("nguba.exe"), b"ancien").unwrap();
        install_files(&v, &inst).unwrap();
        assert_eq!(std::fs::read(inst.join("nguba.exe")).unwrap(), exe);
        assert_eq!(std::fs::read(inst.join("nguba.exe.old")).unwrap(), b"ancien");

        std::fs::write(staged.join("nguba.exe"), b"piege").unwrap();
        assert!(verify_staged(&staged, &pubhex, "0.13.1").is_err(), "fichier modifié après téléchargement refusé");
        std::fs::write(staged.join(MANIFEST), b"{}").unwrap();
        assert!(verify_staged(&staged, &pubhex, "0.13.1").is_err(), "manifeste remplacé refusé");
        let evil = AppRelease { files: vec![AppFile { name: "..\\evil.dll".into(), ..r.files[0].clone() }], ..r.clone() };
        let em = serde_json::to_vec(&evil).unwrap();
        assert!(parse_manifest(&em, &hex::encode(key.sign(&em).to_bytes()), &pubhex).is_err());
    }

    #[test]
    fn programs_needing_a_missing_dll_are_refused() {
        let pe = |dlls: &[(&str, &[&str])]| nguba_engine::risk::synthetic_pe(b".text\0\0\0", b"x", dlls);
        let k: (&str, &[&str]) = ("KERNEL32.dll", &["Sleep"]);
        assert!(check_standalone("a.exe", &pe(&[k])).is_ok());
        for missing in ["WebView2Loader.dll", "VCRUNTIME140.dll", "MSVCP140.dll"] {
            let e = check_standalone("a.exe", &pe(&[k, (missing, &["f"])])).unwrap_err();
            assert!(e.contains(&missing.to_lowercase()), "{e}");
        }
        assert!(check_standalone("a.exe", b"pas un programme").is_err());
    }

    #[test]
    fn only_other_versions_are_removed() {
        let d = tempfile::tempdir().unwrap();
        for v in ["1.0.0", "1.1.0"] {
            std::fs::create_dir_all(d.path().join(v)).unwrap();
            std::fs::write(d.path().join(v).join("nguba.exe"), b"MZ").unwrap();
        }
        remove_other_versions(d.path(), "1.1.0");
        assert!(!d.path().join("1.0.0").exists());
        assert!(d.path().join("1.1.0/nguba.exe").exists());
    }

    fn signed_stage(dir: &Path, version: &str, exe: &[u8]) -> String {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut r = release(exe);
        r.version = version.into();
        let m = serde_json::to_vec(&r).unwrap();
        let sig = hex::encode(key.sign(&m).to_bytes());
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(&r.files[0].name), exe).unwrap();
        write_manifest(&Available { release: r, manifest: m, sig }, dir).unwrap();
        hex::encode(key.verifying_key().to_bytes())
    }

    /// Attaque CD-01 : le programme vérifié est remplacé juste après la
    /// vérification. Avant la correction, `install_files` relisait le disque
    /// et installait le fichier piégé (exécuté ensuite en SYSTEM).
    #[test]
    fn swap_after_verification_installs_the_verified_bytes() {
        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        let pubhex = signed_stage(&staged, "0.20.0", b"MZ programme signe");
        let v = verify_staged(&staged, &pubhex, "0.17.0").unwrap();
        std::fs::write(staged.join("nguba.exe"), b"MZ PIEGE").unwrap();
        let inst = d.path().join("inst");
        std::fs::create_dir_all(&inst).unwrap();
        install_files(&v, &inst).unwrap();
        assert_eq!(std::fs::read(inst.join("nguba.exe")).unwrap(), b"MZ programme signe");
    }

    /// Même attaque, mais avec un programme concurrent qui échange le fichier
    /// en boucle pendant la vérification et l'installation : le résultat est
    /// soit un refus, soit le programme signé, jamais le piège.
    #[test]
    fn racing_swapper_never_gets_its_file_installed() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        let good = b"MZ programme signe".to_vec();
        let pubhex = signed_stage(&staged, "0.20.0", &good);
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let target = staged.join("nguba.exe");
        let swapper = std::thread::spawn(move || {
            let mut i = 0u64;
            while !s2.load(Ordering::Relaxed) {
                let content: &[u8] = if i.is_multiple_of(2) { b"MZ PIEGE" } else { b"MZ programme signe" };
                let tmp = target.with_extension(format!("t{i}"));
                let _ = std::fs::write(&tmp, content);
                let _ = std::fs::rename(&tmp, &target);
                i += 1;
            }
        });
        let inst = d.path().join("inst");
        std::fs::create_dir_all(&inst).unwrap();
        let (mut ok, mut refused) = (0, 0);
        for _ in 0..300 {
            match verify_staged(&staged, &pubhex, "0.17.0") {
                Ok(v) => {
                    install_files(&v, &inst).unwrap();
                    assert_eq!(std::fs::read(inst.join("nguba.exe")).unwrap(), good, "le piège a été installé");
                    ok += 1;
                }
                Err(_) => refused += 1,
            }
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();
        assert!(ok + refused == 300);
    }

    /// Attaque CD-05 : rejouer un ancien manifeste authentique (signé) pour
    /// faire réinstaller une version vulnérable, ou réinstaller la même.
    #[test]
    fn downgrade_and_replay_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        let pubhex = signed_stage(&staged, "0.14.0", b"MZ ancienne version");
        let e = verify_staged(&staged, &pubhex, "0.17.0").unwrap_err();
        assert!(e.contains("pas plus récente"), "{e}");
        assert!(verify_staged(&staged, &pubhex, "0.14.0").is_err(), "même version rejouée");
        assert!(verify_staged(&staged, &pubhex, "0.13.9").is_ok());
    }

    /// Manifeste signé avec une autre clé (attaquant réseau ou dépôt compromis
    /// sans la clé) : refusé.
    #[test]
    fn manifest_signed_by_another_key_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        let _ = signed_stage(&staged, "9.0.0", b"MZ x");
        let other = hex::encode(SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes());
        assert!(verify_staged(&staged, &other, "0.17.0").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn staged_file_replaced_by_link_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let staged = d.path().join("staged");
        let pubhex = signed_stage(&staged, "0.20.0", b"MZ programme signe");
        let elsewhere = d.path().join("copie.exe");
        std::fs::write(&elsewhere, b"MZ programme signe").unwrap();
        std::fs::remove_file(staged.join("nguba.exe")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, staged.join("nguba.exe")).unwrap();
        assert!(verify_staged(&staged, &pubhex, "0.17.0").is_err());
    }
}
