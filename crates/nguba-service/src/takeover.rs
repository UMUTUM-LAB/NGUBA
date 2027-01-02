//! Reprise du dossier de données par le service.
//!
//! Tout le monde peut créer un dossier dans `%ProgramData%`. Un programme sans
//! droits pouvait donc préparer `Nguba` avant l'installation (fausse configuration,
//! liens vers d'autres dossiers), ou changer la quarantaine vide en lien. Avant de
//! lire ou d'écrire quoi que ce soit, le service :
//! - retire les liens et jonctions (le lien seul, jamais ce qu'il désigne) ;
//! - met de côté ce qui n'appartient ni à SYSTEM ni aux administrateurs : rien
//!   n'est supprimé, tout va dans `non-verifie-<date>` ;
//! - laisse le contenu de la quarantaine, où les utilisateurs ont le droit de
//!   déposer des fichiers (voir `read_with_owner` pour la restauration).

#![cfg_attr(not(windows), allow(dead_code))]

use std::io;
use std::path::{Path, PathBuf};

/// Dossiers de ce qui a été mis de côté.
const ASIDE: &str = "non-verifie-";
const QUARANTINE: &str = "Quarantine";

/// Lien symbolique ou jonction (Rust reconnaît les deux sous Windows).
pub fn is_link(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
}

/// Supprime un lien sans toucher à ce qu'il désigne.
pub fn remove_link(p: &Path) -> io::Result<()> {
    std::fs::remove_dir(p).or_else(|_| std::fs::remove_file(p))
}

/// Ce que la reprise a trouvé, et ce qu'elle n'a pas pu faire.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub links: Vec<PathBuf>,
    pub aside: Vec<PathBuf>,
    pub errors: Vec<String>,
}

impl Found {
    /// Phrase pour le journal, s'il y a quelque chose à dire.
    pub fn text(&self) -> Option<String> {
        if self.links.is_empty() && self.aside.is_empty() {
            return None;
        }
        let name = |p: &PathBuf| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let list = |v: &[PathBuf]| v.iter().take(5).map(name).collect::<Vec<_>>().join(", ") + if v.len() > 5 { "…" } else { "" };
        let mut t = Vec::new();
        if !self.links.is_empty() {
            t.push(format!("Liens retirés du dossier de Nguba : {}.", list(&self.links)));
        }
        if !self.aside.is_empty() {
            t.push(format!(
                "Fichiers créés par un programme sans droits d'administrateur, mis de côté dans le dossier de Nguba sans être utilisés : {}.",
                list(&self.aside)
            ));
        }
        Some(t.join(" "))
    }
}

/// Retire un lien posé à la place du dossier lui-même.
pub fn unlink_root(dir: &Path, found: &mut Found) {
    if is_link(dir) {
        match remove_link(dir) {
            Ok(()) => found.links.push(dir.to_path_buf()),
            Err(e) => found.errors.push(format!("{} : {e}", dir.display())),
        }
    }
}

/// Nettoie le dossier de données, déjà repris. `trusted` : l'élément appartient-il
/// au système ou aux administrateurs ?
pub fn clean(data: &Path, stamp: u64, trusted: &dyn Fn(&Path) -> bool, found: &mut Found) {
    let aside = data.join(format!("{ASIDE}{stamp}"));
    walk(data, data, &aside, trusted, found);
}

fn walk(data: &Path, dir: &Path, aside: &Path, trusted: &dyn Fn(&Path) -> bool, found: &mut Found) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => return found.errors.push(format!("{} : {e}", dir.display())),
    };
    for p in entries.flatten().map(|e| e.path()) {
        let top = dir == data;
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if is_link(&p) {
            match remove_link(&p) {
                Ok(()) => found.links.push(p),
                Err(e) => found.errors.push(format!("{} : {e}", p.display())),
            }
            continue;
        }
        let is_dir = p.is_dir();
        // La quarantaine garde ce que les utilisateurs y ont mis ; ses droits sont repris à part.
        if top && is_dir && (name == QUARANTINE || name.starts_with(ASIDE)) {
            continue;
        }
        if !trusted(&p) {
            let dest = aside.join(format!("{}-{name}", found.aside.len() + 1));
            match std::fs::create_dir_all(aside).and_then(|_| std::fs::rename(&p, &dest)) {
                Ok(()) => found.aside.push(p),
                Err(e) => found.errors.push(format!("{} : {e}", p.display())),
            }
        } else if is_dir && !(top && name == "Vault") {
            // Le coffre est fermé à tous depuis sa création : inutile de relire ses milliers de copies.
            walk(data, &p, aside, trusted, found);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    /// A-22 : dossier préparé par un utilisateur avant l'installation du service.
    #[test]
    fn prepared_folder_is_never_trusted() {
        let t = tempfile::tempdir().unwrap();
        let (data, out) = (t.path().join("Nguba"), t.path().join("systeme"));
        for d in [data.join("rules"), data.join("Quarantine"), data.join("piege"), out.clone()] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(out.join("important.dll"), b"intact").unwrap();
        for f in ["events.jsonl", "config.json", "rules/ok.pack", "rules/pose-par-lui.yar", "Quarantine/a.json", "piege/x"] {
            fs::write(data.join(f), f).unwrap();
        }
        symlink(&out, data.join("Vault")).unwrap();
        symlink(out.join("important.dll"), data.join("service-error.txt")).unwrap();
        symlink(&out, data.join("rules/lien")).unwrap();

        let bad = ["config.json", "pose-par-lui.yar", "piege"];
        let trusted = |p: &Path| !bad.contains(&p.file_name().unwrap().to_str().unwrap());
        let mut f = Found::default();
        clean(&data, 7, &trusted, &mut f);

        assert_eq!(f.errors, Vec::<String>::new());
        assert_eq!((f.links.len(), f.aside.len()), (3, 3), "{f:?}");
        for gone in ["config.json", "rules/pose-par-lui.yar", "piege", "Vault", "service-error.txt", "rules/lien"] {
            assert!(fs::symlink_metadata(data.join(gone)).is_err(), "{gone} encore en place");
        }
        for kept in ["events.jsonl", "rules/ok.pack", "Quarantine/a.json"] {
            assert!(data.join(kept).is_file(), "{kept} perdu");
        }
        // Rien n'est supprimé, et la cible des liens n'a pas bougé.
        assert_eq!(fs::read_dir(data.join("non-verifie-7")).unwrap().count(), 3);
        assert_eq!(fs::read(out.join("important.dll")).unwrap(), b"intact");
        assert!(f.text().unwrap().contains("config.json"));

        // Deuxième passage : plus rien à faire.
        let mut g = Found::default();
        clean(&data, 8, &trusted, &mut g);
        assert_eq!(g, Found::default());
        assert_eq!(g.text(), None);
    }

    #[test]
    fn the_folder_itself_can_be_a_link() {
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("systeme");
        fs::create_dir(&out).unwrap();
        fs::write(out.join("a"), b"a").unwrap();
        let data = t.path().join("Nguba");
        symlink(&out, &data).unwrap();
        let mut f = Found::default();
        unlink_root(&data, &mut f);
        assert_eq!(f.links.len(), 1);
        assert!(!data.exists() && out.join("a").is_file());
    }
}
