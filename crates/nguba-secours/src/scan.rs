//! Analyse des volumes et mise à l'abri des menaces.

use crate::pc::{find, Volume};
use nguba_engine::big::Coverage;
use nguba_engine::{Detection, Engine, ScanEvent};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

/// Ce qui a été trouvé, et si on peut l'enlever sans risque.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Trust {
    /// Reconnu par une règle signée de Nguba : proposé à la quarantaine.
    Threat,
    /// Accusé seulement par une base communautaire, ou nom suspect : à vérifier.
    Doubt,
    /// Fichier que l'utilisateur a autorisé dans Nguba.
    Allowed,
    /// Composant d'origine de Windows : l'enlever pourrait empêcher le démarrage.
    System,
    /// Lettre du disque inconnue : on ne saurait pas le restaurer.
    NoLetter,
}

impl Trust {
    pub fn removable(self) -> bool {
        !matches!(self, Trust::System | Trust::NoLetter)
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: PathBuf,
    /// Chemin vu par Windows (ou chemin sur le volume si la lettre est inconnue).
    pub shown: String,
    pub sha256: String,
    pub detections: Vec<Detection>,
    pub trust: Trust,
    /// Identifiant de quarantaine, une fois le fichier isolé.
    pub quarantine_id: Option<String>,
    pub error: Option<String>,
}

impl Finding {
    pub fn reason(&self) -> String {
        self.detections.first().map(|d| d.description.clone().filter(|t| !t.is_empty()).unwrap_or_else(|| d.rule.clone())).unwrap_or_default()
    }
}

/// Dossiers où un programme malveillant s'installe : bien plus rapide que tout
/// le disque, et couvre les programmes, les pilotes et les profils.
pub fn targeted(v: &Volume) -> Vec<PathBuf> {
    if !v.has_windows {
        return vec![v.root.clone()];
    }
    let mut out: Vec<PathBuf> = ["ProgramData", "Program Files", "Program Files (x86)", "Windows/System32", "Windows/SysWOW64", "Windows/Temp", "Windows/Tasks"]
        .iter()
        .filter_map(|d| find(&v.root, d))
        .collect();
    if let Some(users) = find(&v.root, "Users") {
        for u in std::fs::read_dir(users).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
            out.extend(["AppData", "Desktop", "Downloads", "Documents"].iter().filter_map(|d| find(&u.path(), d)));
            // Bureau et Documents déplacés par OneDrive.
            out.extend(std::fs::read_dir(u.path()).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir()) && nguba_engine::places::is_synced(Path::new(&e.file_name()))).map(|e| e.path()));
            // Programmes posés directement dans le dossier de l'utilisateur.
            out.extend(files_in(&u.path()));
        }
    }
    out.extend(files_in(&v.root));
    if let Some(w) = find(&v.root, "Windows") {
        out.extend(files_in(&w));
    }
    out
}

fn files_in(d: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(d).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).map(|e| e.path()).collect()
}

/// Dossiers jamais analysés : données de Nguba (quarantaine, règles, coffre).
pub fn excluded(v: &Volume) -> Vec<PathBuf> {
    find(&v.root, "ProgramData/Nguba").into_iter().collect()
}

/// Fichier d'origine de Windows ? Ils ont tous un second nom dans le magasin de
/// composants (`WinSxS`), qu'un fichier ajouté par un virus n'a pas.
fn windows_component(rel: &str, links: u64) -> bool {
    let l = rel.to_lowercase().replace('\\', "/");
    l.starts_with("windows/winsxs/") || (l.starts_with("windows/") && links > 1)
}

fn links(p: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    p.symlink_metadata().map(|m| m.nlink()).unwrap_or(1)
}

pub fn finding(v: &Volume, path: &Path, sha256: String, detections: Vec<Detection>, allowed: &dyn Fn(&str) -> bool, sure: bool) -> Finding {
    let rel = path.strip_prefix(&v.root).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let shown = v.windows_path(path);
    // Une grosse archive ou image de disque contient aussi les données de l'utilisateur.
    let holds_data = path.metadata().is_ok_and(|m| m.len() > nguba_engine::DEFAULT_MAX_FILE_SIZE) && nguba_engine::big::holds_other_files(path);
    let trust = if shown.is_none() {
        Trust::NoLetter
    } else if windows_component(&rel, links(path)) {
        Trust::System
    } else if allowed(&sha256) {
        Trust::Allowed
    } else if !sure || holds_data || detections.iter().all(Detection::is_community) {
        Trust::Doubt
    } else {
        Trust::Threat
    };
    Finding { path: path.into(), shown: shown.unwrap_or_else(|| format!("(disque sans lettre) {}", rel.replace('/', "\\"))), sha256, detections, trust, quarantine_id: None, error: None }
}

#[derive(Debug, Clone, Default)]
pub struct Progress {
    pub scanned: u64,
    /// Gros fichiers contrôlés rapidement, puis fichiers lus en partie.
    pub quick_checks: u64,
    pub partial_reads: u64,
    pub errors: u64,
    pub threats: usize,
    pub current: String,
}

/// Réglages communs à tous les volumes.
pub struct Scanner<'a> {
    pub engine: &'a Engine,
    pub threads: usize,
    pub cancel: &'a AtomicBool,
    /// Empreinte d'un fichier autorisé par l'utilisateur ?
    pub allowed: &'a dyn Fn(&str) -> bool,
}

/// Analyse un volume. `on_step` est appelé à chaque fichier.
pub fn volume(s: &Scanner, v: &Volume, targets: &[PathBuf], p: &mut Progress, mut on_step: impl FnMut(&Progress)) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    s.engine.scan_targets(targets, &excluded(v), s.threads, s.cancel, |ev| {
        match ev {
            ScanEvent::Scanned(r) => {
                p.scanned += 1;
                p.quick_checks += (r.coverage == Coverage::Quick) as u64;
                p.partial_reads += (r.coverage == Coverage::Partial) as u64;
                p.current = v.windows_path(&r.path).unwrap_or_else(|| r.path.to_string_lossy().into_owned());
                if r.is_infected() && !out.iter().any(|f| f.path == r.path) {
                    p.threats += 1;
                    out.push(finding(v, &r.path, r.sha256, r.detections, s.allowed, true));
                }
            }
            ScanEvent::Skipped { .. } => {}
            ScanEvent::Error { .. } => p.errors += 1,
        }
        on_step(p);
    });
    out
}

/// Bibliothèques cachées derrière rundll32 qui existent sur le disque.
pub fn hidden(volumes: &[Volume], libraries: &[(String, String)], known: &[Finding], allowed: &dyn Fn(&str) -> bool) -> Vec<Finding> {
    let mut out = Vec::new();
    for (win, origin) in libraries {
        let mut c = win.chars();
        let letter = c.next().map(|l| l.to_ascii_uppercase());
        let Some(rel) = c.as_str().strip_prefix(":\\") else { continue };
        for v in volumes.iter().filter(|v| v.letter.is_some() && v.letter == letter) {
            let Some(p) = find(&v.root, rel).filter(|p| p.is_file()) else { continue };
            if known.iter().any(|f| f.path == p) {
                continue;
            }
            let Ok(sha256) = nguba_engine::sha256_file(&p) else { continue };
            let d = Detection {
                rule: "hidden_library".into(),
                namespace: "nguba/demarrage".into(),
                description: Some(format!("Nom tiré au sort, lancé en cachette par rundll32 ({origin})")),
                author: None,
            };
            out.push(finding(v, &p, sha256, vec![d], allowed, false));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eicar() -> Vec<u8> {
        format!("{}{}", "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*").into_bytes()
    }

    fn windows_disk(root: &Path) -> Volume {
        for d in ["Windows/System32", "Windows/WinSxS/x", "Users/Eric/Downloads", "ProgramData/Nguba/Quarantine", "Jeux"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        Volume { root: root.into(), device: "/dev/x".into(), size: 0, mount_id: None, letter: Some('C'), has_windows: true }
    }

    #[test]
    fn scan_sorts_what_can_be_removed() {
        let d = tempfile::tempdir().unwrap();
        let v = windows_disk(d.path());
        std::fs::write(d.path().join("Users/Eric/Downloads/a.com"), eicar()).unwrap();
        std::fs::write(d.path().join("ProgramData/Nguba/Quarantine/q.com"), eicar()).unwrap();
        std::fs::write(d.path().join("Jeux/hors-cible.com"), eicar()).unwrap();
        // Composant de Windows : deux noms pour le même fichier.
        std::fs::write(d.path().join("Windows/WinSxS/x/w.com"), eicar()).unwrap();
        std::fs::hard_link(d.path().join("Windows/WinSxS/x/w.com"), d.path().join("Windows/System32/w.com")).unwrap();
        let engine = Engine::new().unwrap();
        let mut p = Progress::default();
        let cancel = AtomicBool::new(false);
        let l = volume(&Scanner { engine: &engine, threads: 2, cancel: &cancel, allowed: &|_| false }, &v, &targeted(&v), &mut p, |_| {});
        let by = |n: &str| l.iter().find(|f| f.path.ends_with(n)).map(|f| f.trust);
        assert_eq!(by("a.com"), Some(Trust::Threat));
        assert_eq!(by("q.com"), None, "la quarantaine n'est pas analysée");
        assert_eq!(by("hors-cible.com"), None);
        assert_eq!(by("w.com"), Some(Trust::System));
        assert!(l.iter().any(|f| f.shown == r"C:\Users\Eric\Downloads\a.com"));
        let all = volume(&Scanner { engine: &engine, threads: 2, cancel: &cancel, allowed: &|_| true }, &v, std::slice::from_ref(&v.root), &mut Progress::default(), |_| {});
        assert_eq!(all.iter().find(|f| f.path.ends_with("a.com")).unwrap().trust, Trust::Allowed);
        assert!(all.iter().any(|f| f.path.ends_with("hors-cible.com")));
    }

    #[test]
    fn hidden_library_is_a_doubt_not_a_certainty() {
        let d = tempfile::tempdir().unwrap();
        let v = windows_disk(d.path());
        std::fs::create_dir_all(d.path().join("Program Files (x86)/qNxeSN")).unwrap();
        std::fs::write(d.path().join("Program Files (x86)/qNxeSN/qNxeSN.dll"), b"MZ").unwrap();
        let libs = [(r"c:\Program Files (x86)\qNxeSN\qNxeSN.dll".to_string(), "service qNxeSN".to_string()), (r"C:\absent\absent.dll".into(), "x".into())];
        let l = hidden(std::slice::from_ref(&v), &libs, &[], &|_| false);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].trust, Trust::Doubt);
        assert!(l[0].reason().contains("service qNxeSN"));
        assert!(hidden(&[v], &libs, &l, &|_| false).is_empty(), "pas deux fois");
    }
}
