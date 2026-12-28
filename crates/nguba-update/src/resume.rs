//! Téléchargement qui reprend là où il s'était arrêté.
//!
//! Les octets reçus vont dans un fichier `<nom>.<empreinte>.part`, gardé après
//! une coupure, une fermeture de l'application ou un arrêt de l'ordinateur. La
//! suite est demandée au serveur (en-tête `Range`). Le fichier ne prend son nom
//! définitif qu'une fois complet et conforme à son empreinte signée.

use crate::app::{AppFile, ALLOWED};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Attentes entre deux essais quand la connexion est perdue. Le compte repart
/// de zéro dès que de nouveaux octets arrivent.
pub const PAUSES: &[Duration] =
    &[Duration::from_secs(2), Duration::from_secs(5), Duration::from_secs(10), Duration::from_secs(20), Duration::from_secs(30)];

/// Les octets sont forcés sur le disque par tranches de cette taille. Après une
/// coupure de courant, seule la dernière tranche incomplète est redemandée.
const STEP: u64 = 1024 * 1024;

enum Stop {
    /// Coupure : on peut réessayer.
    Network(String),
    /// Réessayer ne servirait à rien.
    Fatal(String),
}

fn disk(e: std::io::Error) -> Stop {
    Stop::Fatal(format!("écriture sur le disque impossible : {e}"))
}

fn len(p: &Path) -> u64 {
    std::fs::symlink_metadata(p).ok().filter(|m| m.is_file()).map_or(0, |m| m.len())
}

/// L'empreinte dans le nom évite de mélanger deux publications différentes.
fn part_path(f: &AppFile, dir: &Path) -> PathBuf {
    dir.join(format!("{}.{}.part", f.name, f.sha256.get(..16).unwrap_or_default().to_lowercase()))
}

fn matches(p: &Path, f: &AppFile) -> bool {
    let Ok(mut file) = File::open(p) else { return false };
    let mut h = Sha256::new();
    std::io::copy(&mut file, &mut h).is_ok() && hex::encode(h.finalize()) == f.sha256.to_lowercase()
}

/// Octets de `f` déjà présents dans `dir` (estimation, sans contrôle d'empreinte).
pub fn present(f: &AppFile, dir: &Path) -> u64 {
    if len(&dir.join(&f.name)) == f.size { f.size } else { len(&part_path(f, dir)).min(f.size) }
}

/// Télécharge `f` dans `dir`, en gardant ce qui est déjà là. `progress` reçoit
/// le nombre d'octets obtenus pour ce fichier.
pub fn fetch_file(url: &str, f: &AppFile, dir: &Path, pauses: &[Duration], progress: &mut dyn FnMut(u64)) -> Result<(), String> {
    if !ALLOWED.contains(&f.name.as_str()) {
        return Err(format!("{} : fichier non autorisé", f.name));
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let dest = dir.join(&f.name);
    if len(&dest) == f.size && matches(&dest, f) {
        progress(f.size);
        return Ok(());
    }
    let part = part_path(f, dir);
    let kept = len(&part).min(f.size) / STEP * STEP;
    if kept > 0 {
        OpenOptions::new().write(true).open(&part).and_then(|p| p.set_len(kept)).map_err(|e| e.to_string())?;
    } else {
        let _ = std::fs::remove_file(&part);
    }
    let mut resumed = kept > 0;
    loop {
        complete(url, f, &part, pauses, progress)?;
        if matches(&part, f) {
            break;
        }
        let _ = std::fs::remove_file(&part);
        // Un début abîmé sur le disque ne doit pas bloquer la mise à jour :
        // un seul nouvel essai, depuis le début.
        if !std::mem::take(&mut resumed) {
            return Err(format!("{} : empreinte différente de celle annoncée, téléchargement refusé", f.name));
        }
    }
    std::fs::rename(&part, &dest).map_err(|e| e.to_string())
}

/// Répète les demandes jusqu'à avoir tous les octets.
fn complete(url: &str, f: &AppFile, part: &Path, pauses: &[Duration], progress: &mut dyn FnMut(u64)) -> Result<(), String> {
    let (mut best, mut failures) = (len(part), 0);
    loop {
        let e = match request(url, f, part, progress) {
            Ok(()) => return Ok(()),
            Err(Stop::Fatal(e)) => return Err(e),
            Err(Stop::Network(e)) => e,
        };
        let got = len(part);
        if got > best {
            (best, failures) = (got, 0);
        }
        let Some(pause) = pauses.get(failures) else {
            return Err(format!("Connexion perdue pendant le téléchargement. Ce qui est déjà reçu est gardé : cliquez sur « Reprendre la mise à jour » quand Internet sera revenu. ({e})"));
        };
        failures += 1;
        std::thread::sleep(*pause);
    }
}

/// Une demande au serveur, à partir de ce que contient déjà `part`.
fn request(url: &str, f: &AppFile, part: &Path, progress: &mut dyn FnMut(u64)) -> Result<(), Stop> {
    let mut got = len(part);
    progress(got);
    if got == f.size {
        return Ok(());
    }
    // Pas de durée totale maximale : une connexion lente doit pouvoir finir.
    let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(10)).timeout_read(Duration::from_secs(30)).build();
    // « identity » : une réponse compressée fausserait les positions.
    let mut req = agent.get(url).set("Accept-Encoding", "identity");
    if got > 0 {
        req = req.set("Range", &format!("bytes={got}-"));
    }
    let resp = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(416, _)) => {
            std::fs::remove_file(part).map_err(disk)?;
            return Err(Stop::Network("reprise refusée par le serveur".into()));
        }
        Err(ureq::Error::Status(c, _)) if c < 500 && c != 408 && c != 429 => {
            return Err(Stop::Fatal(format!("téléchargement de {url} impossible : réponse {c}")));
        }
        Err(e) => return Err(Stop::Network(e.to_string())),
    };
    if got > 0 {
        let resumes = resp.status() == 206 && resp.header("Content-Range").is_some_and(|r| r.starts_with(&format!("bytes {got}-")));
        if !resumes {
            if resp.status() != 200 {
                std::fs::remove_file(part).map_err(disk)?;
                return Err(Stop::Network("reprise incohérente du serveur".into()));
            }
            got = 0; // le serveur renvoie tout le fichier
        }
    }
    let mut out = OpenOptions::new().create(true).truncate(false).write(true).open(part).map_err(disk)?;
    out.set_len(got).map_err(disk)?;
    out.seek(SeekFrom::Start(got)).map_err(disk)?;
    let mut body = resp.into_reader().take(f.size - got);
    let mut buf = vec![0u8; 64 * 1024];
    let mut synced = got / STEP;
    while got < f.size {
        let n = match body.read(&mut buf) {
            Ok(0) => return Err(Stop::Network("réponse incomplète".into())),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Stop::Network(e.to_string())),
        };
        out.write_all(&buf[..n]).map_err(disk)?;
        got += n as u64;
        if got / STEP > synced {
            out.sync_data().map_err(disk)?;
            synced = got / STEP;
        }
        progress(got);
    }
    out.sync_all().map_err(disk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    struct Server {
        /// Coupe la connexion après ce nombre d'octets, à chaque réponse.
        cut: usize,
        /// Le serveur comprend-il « Range » ?
        ranges: bool,
        /// Nombre de réponses avant de ne plus répondre du tout.
        answers: usize,
    }

    /// Petit serveur HTTP ; renvoie son adresse et la liste des débuts demandés.
    fn serve(content: Vec<u8>, s: Server) -> (String, Arc<Mutex<Vec<usize>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/nguba.exe", l.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        std::thread::spawn(move || {
            for conn in l.incoming().take(s.answers) {
                let mut conn = conn.unwrap();
                let mut start = 0;
                for line in BufReader::new(conn.try_clone().unwrap()).lines() {
                    let line = line.unwrap().to_lowercase();
                    if let Some(r) = line.strip_prefix("range: bytes=") {
                        start = r.trim_end_matches('-').parse().unwrap();
                    }
                    if line.is_empty() {
                        break;
                    }
                }
                log.lock().unwrap().push(start);
                let from = if s.ranges { start } else { 0 };
                let body = &content[from..];
                let head = if from > 0 {
                    format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {from}-{}/{}\r\n", content.len() - 1, content.len())
                } else {
                    "HTTP/1.1 200 OK\r\n".into()
                };
                let _ = write!(conn, "{head}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = conn.write_all(&body[..body.len().min(s.cut)]);
            }
        });
        (url, asked)
    }

    fn sample(n: usize) -> (Vec<u8>, AppFile) {
        let c: Vec<u8> = (0..n).map(|i| (i * 31 + i / 251) as u8).collect();
        let f = AppFile { name: "nguba.exe".into(), url: String::new(), sha256: crate::app::sha256_hex(&c), size: n as u64 };
        (c, f)
    }

    const MIB: usize = STEP as usize;
    const QUICK: &[Duration] = &[Duration::from_millis(5); 3];
    const OK: Server = Server { cut: usize::MAX, ranges: true, answers: 50 };

    #[test]
    fn repeated_cuts_resume_by_themselves() {
        let (c, f) = sample(3 * MIB + 123);
        let (url, asked) = serve(c.clone(), Server { cut: 700_000, ..OK });
        let d = tempfile::tempdir().unwrap();
        let mut seen = Vec::new();
        fetch_file(&url, &f, d.path(), QUICK, &mut |n| seen.push(n)).unwrap();
        assert_eq!(std::fs::read(d.path().join("nguba.exe")).unwrap(), c);
        assert_eq!(*asked.lock().unwrap(), [0, 700_000, 1_400_000, 2_100_000, 2_800_000]);
        assert!(seen.is_sorted(), "la barre ne recule pas");
        assert_eq!(seen.last(), Some(&f.size));
    }

    #[test]
    fn next_launch_continues_the_kept_part() {
        let (c, f) = sample(3 * MIB);
        let d = tempfile::tempdir().unwrap();
        let (url, _) = serve(c.clone(), Server { cut: 2 * MIB + 500, answers: 1, ..OK });
        let e = fetch_file(&url, &f, d.path(), &[], &mut |_| {}).unwrap_err();
        assert!(e.contains("Reprendre"), "{e}");
        assert!(!d.path().join("nguba.exe").exists(), "fichier incomplet jamais présenté comme prêt");
        assert_eq!(present(&f, d.path()), 2 * STEP + 500);

        let (url, asked) = serve(c.clone(), OK);
        fetch_file(&url, &f, d.path(), &[], &mut |_| {}).unwrap();
        assert_eq!(*asked.lock().unwrap(), [2 * MIB]);
        assert_eq!(std::fs::read(d.path().join("nguba.exe")).unwrap(), c);

        // Déjà complet : plus rien n'est demandé.
        fetch_file(&url, &f, d.path(), &[], &mut |_| {}).unwrap();
        assert_eq!(asked.lock().unwrap().len(), 1);
        assert_eq!(present(&f, d.path()), f.size);
    }

    #[test]
    fn server_without_ranges_restarts_from_zero() {
        let (c, f) = sample(2 * MIB);
        let d = tempfile::tempdir().unwrap();
        std::fs::write(part_path(&f, d.path()), &c[..MIB]).unwrap();
        let (url, _) = serve(c.clone(), Server { ranges: false, ..OK });
        fetch_file(&url, &f, d.path(), &[], &mut |_| {}).unwrap();
        assert_eq!(std::fs::read(d.path().join("nguba.exe")).unwrap(), c);
        // S'il coupe toujours au même endroit, on finit par s'arrêter.
        let d = tempfile::tempdir().unwrap();
        let (url, asked) = serve(c, Server { ranges: false, cut: 1000, ..OK });
        assert!(fetch_file(&url, &f, d.path(), QUICK, &mut |_| {}).is_err());
        assert_eq!(asked.lock().unwrap().len(), 4);
    }

    #[test]
    fn damaged_part_is_downloaded_again_and_wrong_content_refused() {
        let (c, f) = sample(2 * MIB);
        let d = tempfile::tempdir().unwrap();
        std::fs::write(part_path(&f, d.path()), vec![0u8; MIB]).unwrap();
        let (url, asked) = serve(c.clone(), OK);
        fetch_file(&url, &f, d.path(), &[], &mut |_| {}).unwrap();
        assert_eq!(*asked.lock().unwrap(), [MIB, 0]);
        assert_eq!(std::fs::read(d.path().join("nguba.exe")).unwrap(), c);

        let d = tempfile::tempdir().unwrap();
        let (url, asked) = serve(vec![7u8; 2 * MIB], OK);
        let e = fetch_file(&url, &f, d.path(), QUICK, &mut |_| {}).unwrap_err();
        assert!(e.contains("empreinte différente"), "{e}");
        assert_eq!(asked.lock().unwrap().len(), 1);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0, "rien n'est gardé");
    }
}
