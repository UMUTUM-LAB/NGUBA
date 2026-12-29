//! Avis de nouvelle version : petit fichier signé par NGUBA, publié avec les
//! signatures. Il donne l'empreinte de chaque APK. Rien n'est installé tout
//! seul : Android demande l'accord de l'utilisateur.

use nguba_engine::bundle;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Release {
    pub version: String,
    /// Page de téléchargement.
    pub url: String,
    /// Nouveautés, en une ou deux phrases.
    #[serde(default)]
    pub notes: String,
    /// Un fichier par type de processeur : `arm64`, `armv7`.
    #[serde(default)]
    pub apk: BTreeMap<String, File>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct File {
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

const MAX: u64 = 200 * 1024 * 1024;

impl File {
    fn valid(&self) -> bool {
        self.url.starts_with(HOME) && self.sha256.len() == 64 && self.sha256.bytes().all(|b| b.is_ascii_hexdigit()) && (1..=MAX).contains(&self.size)
    }
}

/// Seule adresse acceptée, même dans un avis bien signé.
const HOME: &str = "https://github.com/UMUTUM-LAB/";

fn number(v: &str) -> Option<[u32; 3]> {
    let mut p = v.split('.').map(|x| x.parse().ok());
    let n = [p.next()??, p.next()??, p.next()??];
    p.next().is_none().then_some(n)
}

/// L'avis, s'il annonce une version plus récente que `current`.
pub fn newer(bytes: &[u8], sig: &str, current: &str) -> io::Result<Option<Release>> {
    bundle::verify_detached_with(bytes, sig, bundle::PUBLIC_KEY_HEX)?;
    parse(bytes, current)
}

fn parse(bytes: &[u8], current: &str) -> io::Result<Option<Release>> {
    let r: Release = serde_json::from_slice(bytes)?;
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "avis de version illisible");
    let (new, own) = (number(&r.version).ok_or_else(bad)?, number(current).ok_or_else(bad)?);
    if !r.url.starts_with(HOME) || !r.apk.values().all(File::valid) {
        return Err(bad());
    }
    Ok((new > own).then_some(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_newer_versions_from_our_page() {
        let f = |v: &str, u: &str| parse(format!(r#"{{"version":"{v}","url":"{u}"}}"#).as_bytes(), "0.30.0");
        let page = "https://github.com/UMUTUM-LAB/cubic-defender-updates";
        assert_eq!(f("0.30.1", page).unwrap().unwrap().version, "0.30.1");
        assert!(f("1.0.0", page).unwrap().is_some());
        assert!(f("0.30.0", page).unwrap().is_none());
        assert!(f("0.9.9", page).unwrap().is_none());
        assert!(f("0.31.0", "https://github.com/autre/x").is_err());
        assert!(f("0.31", page).is_err());
        let g = |u: &str, h: &str, n: u64| parse(format!(r#"{{"version":"1.3.0","url":"{page}","apk":{{"arm64":{{"url":"{u}","sha256":"{h}","size":{n}}}}}}}"#).as_bytes(), "1.1.0");
        let (file, hash) = (format!("{page}/a.apk"), "a".repeat(64));
        assert_eq!(g(&file, &hash, 9).unwrap().unwrap().apk["arm64"].size, 9);
        assert!(g("https://exemple.com/a.apk", &hash, 9).is_err());
        assert!(g(&file, "abc", 9).is_err());
        assert!(g(&file, &hash, 0).is_err());
        assert!(newer(b"{}", &"00".repeat(64), "0.30.0").is_err());
    }
}
