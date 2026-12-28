//! Envoi du rapport. L'accord de l'utilisateur est vérifié par l'appelant.

use crate::{Report, CONTENT_VERSION, FIRST_WINDOW, PERIOD};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Adresse de la boîte de réception (`tools/reception`). `None` : rien ne part
/// et la case n'est pas proposée.
pub type Receiver = Option<&'static str>;
pub const RECEIVER: Receiver = Some("https://nguba-reception.umutum-lab.workers.dev/");

/// Un rapport montré à l'utilisateur est envoyé tel quel s'il accepte dans l'heure.
const SHOWN_VALID: u64 = 3600;

/// Un seul envoi à la fois : bouton et envoi automatique.
static SENDING: Mutex<()> = Mutex::new(());

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    /// Fin de la période déjà envoyée (ou refusée par l'utilisateur).
    covered: u64,
    /// Date du dernier envoi réussi.
    sent_at: u64,
    last: Option<Report>,
    pending: Option<Pending>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    until: u64,
    /// Un envoi a été tenté : le serveur l'a peut-être déjà reçu, donc le même
    /// rapport (même identifiant) est renvoyé.
    tried: bool,
    report: Report,
}

fn file(dir: &Path) -> PathBuf {
    dir.join("activity.json")
}

fn load(dir: &Path) -> State {
    std::fs::read(file(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save(dir: &Path, s: &State) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(s).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(dir).and_then(|()| std::fs::write(file(dir), bytes)).map_err(|e| format!("Rapport non enregistré : {e}"))
}

/// Rapport à montrer ou à envoyer. `build(since)` le construit.
fn prepare(s: &mut State, now: u64, build: impl FnOnce(u64) -> Report) -> Report {
    if let Some(p) = &s.pending {
        // Un rapport d'un ancien format n'est plus couvert par l'accord.
        let shown = p.report.format == CONTENT_VERSION;
        if shown && (p.tried || (p.until <= now && now - p.until < SHOWN_VALID)) {
            return p.report.clone();
        }
    }
    // Une horloge reculée ne doit pas bloquer les rapports suivants.
    let covered = if s.covered > now { 0 } else { s.covered };
    let mut report = build(covered.max(now.saturating_sub(FIRST_WINDOW)));
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    report.id = hex::encode(id);
    s.pending = Some(Pending { until: now, tried: false, report: report.clone() });
    report
}

/// Le rapport exact qui partira si l'utilisateur accepte.
pub fn preview(dir: &Path, now: u64, build: impl FnOnce(u64) -> Report) -> Result<Report, String> {
    let _one = SENDING.lock().unwrap_or_else(|e| e.into_inner());
    let mut s = load(dir);
    let r = prepare(&mut s, now, build);
    save(dir, &s)?;
    Ok(r)
}

/// Date du dernier envoi et son contenu.
pub fn last_sent(dir: &Path) -> Option<(u64, Report)> {
    let s = load(dir);
    s.last.map(|r| (s.sent_at, r))
}

/// Date du prochain envoi automatique (passée ou 0 : maintenant).
pub fn next_due(dir: &Path) -> u64 {
    let s = load(dir);
    if s.sent_at == 0 { 0 } else { s.sent_at + PERIOD }
}

/// L'utilisateur retire son accord : ce qui attendait est effacé, et la période
/// écoulée ne partira jamais, même s'il accepte de nouveau plus tard.
pub fn discard(dir: &Path, now: u64) -> Result<(), String> {
    let _one = SENDING.lock().unwrap_or_else(|e| e.into_inner());
    let mut s = load(dir);
    s.pending = None;
    s.covered = now;
    save(dir, &s)
}

/// Envoie le rapport. `allowed` est relu juste avant l'envoi : l'utilisateur a pu
/// retirer son accord entre-temps.
pub fn send_now(dir: &Path, url: &str, now: u64, allowed: impl FnOnce() -> bool, build: impl FnOnce(u64) -> Report) -> Result<(), String> {
    let _one = SENDING.lock().unwrap_or_else(|e| e.into_inner());
    if !allowed() {
        return Err("L'envoi des activités est désactivé.".into());
    }
    let mut s = load(dir);
    let report = prepare(&mut s, now, build);
    if let Some(p) = s.pending.as_mut() {
        p.tried = true;
    }
    save(dir, &s)?;
    match post(url, &report) {
        Ok(()) => {}
        Err(Failure::Later(e)) => return Err(e),
        // Le même rapport serait toujours refusé : on passe à la période suivante.
        Err(Failure::Refused(e)) => {
            s.covered = s.pending.take().map_or(now, |p| p.until);
            save(dir, &s)?;
            return Err(e);
        }
    }
    s.covered = s.pending.take().map_or(now, |p| p.until);
    s.sent_at = now;
    s.last = Some(report);
    save(dir, &s)
}

enum Failure {
    Later(String),
    Refused(String),
}

fn post(url: &str, report: &Report) -> Result<(), Failure> {
    let local = cfg!(test) && url.starts_with("http://127.0.0.1:");
    if !url.starts_with("https://") && !local {
        return Err(Failure::Later("Adresse de réception non sécurisée : rien n'a été envoyé.".into()));
    }
    let body = serde_json::to_string(report).map_err(|e| Failure::Later(e.to_string()))?;
    // Aucune redirection : le rapport ne va qu'à l'adresse prévue.
    let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(10)).timeout(Duration::from_secs(30)).redirects(0).build();
    let sent = agent.post(url).set("Content-Type", "application/json").set("User-Agent", concat!("Nguba/", env!("CARGO_PKG_VERSION"))).send_string(&body);
    match sent {
        Ok(r) if (200..300).contains(&r.status()) => Ok(()),
        Err(ureq::Error::Status(c @ (400 | 413 | 422), _)) => Err(Failure::Refused(format!("Le rapport a été refusé par le serveur (code {c})."))),
        Ok(r) => Err(Failure::Later(format!("Réponse inattendue du serveur (code {}). Nguba réessaiera.", r.status()))),
        Err(ureq::Error::Status(c, _)) => Err(Failure::Later(format!("Le serveur n'a pas pris le rapport (code {c}). Nguba réessaiera."))),
        Err(ureq::Error::Transport(_)) => Err(Failure::Later("Serveur injoignable. Nguba réessaiera.".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    const NOW: u64 = 1_798_473_600;

    /// Serveur d'essai : répond les codes donnés, un par envoi, et rend les corps reçus.
    fn server(codes: &'static [u16]) -> (String, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for code in codes {
                let (mut c, _) = l.accept().unwrap();
                let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
                loop {
                    let n = c.read(&mut tmp).unwrap();
                    buf.extend_from_slice(&tmp[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                    let len: usize = head.lines().find_map(|h| h.to_lowercase().strip_prefix("content-length: ").map(|v| v.parse().unwrap())).unwrap();
                    if body.len() >= len {
                        tx.send(body.to_string()).unwrap();
                        break;
                    }
                }
                write!(c, "HTTP/1.1 {code} X\r\nLocation: http://127.0.0.1:9/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            }
        });
        (url, rx)
    }

    fn since(s: u64) -> Report {
        Report { format: CONTENT_VERSION, signatures: s, ..Default::default() }
    }

    #[test]
    fn sends_what_was_shown_then_only_the_rest() {
        let d = tempfile::tempdir().unwrap();
        let (url, rx) = server(&[201, 201]);
        let shown = preview(d.path(), NOW, since).unwrap();
        assert_eq!(shown.signatures, NOW - FIRST_WINDOW);
        send_now(d.path(), &url, NOW + 60, || true, since).unwrap();
        assert_eq!(serde_json::from_str::<Report>(&rx.recv().unwrap()).unwrap(), shown);
        assert_eq!(last_sent(d.path()), Some((NOW + 60, shown.clone())));
        assert_eq!(next_due(d.path()), NOW + 60 + PERIOD);
        send_now(d.path(), &url, NOW + PERIOD, || true, since).unwrap();
        let second: Report = serde_json::from_str(&rx.recv().unwrap()).unwrap();
        assert_eq!(second.signatures, NOW, "la suite commence où finit le rapport montré");
        assert_ne!(second.id, shown.id);
    }

    #[test]
    fn a_failed_report_is_sent_again_unchanged() {
        let d = tempfile::tempdir().unwrap();
        let (url, rx) = server(&[503, 302, 201]);
        assert!(send_now(d.path(), &url, NOW, || true, since).is_err());
        assert!(send_now(d.path(), &url, NOW + PERIOD, || true, since).is_err(), "une redirection n'est pas suivie");
        assert_eq!(last_sent(d.path()), None);
        send_now(d.path(), &url, NOW + 2 * PERIOD, || true, since).unwrap();
        let ids: Vec<String> = rx.iter().take(3).map(|b| serde_json::from_str::<Report>(&b).unwrap().id).collect();
        assert!(ids[0].len() == 32 && ids.iter().all(|i| *i == ids[0]));
    }

    #[test]
    fn a_refused_report_is_not_sent_forever() {
        let d = tempfile::tempdir().unwrap();
        let (url, _rx) = server(&[400]);
        assert!(send_now(d.path(), &url, NOW, || true, since).is_err());
        assert_eq!(preview(d.path(), NOW + 1, since).unwrap().signatures, NOW);
    }

    #[test]
    fn nothing_leaves_without_consent_or_encryption() {
        let d = tempfile::tempdir().unwrap();
        assert!(send_now(d.path(), "https://127.0.0.1:9/", NOW, || false, |_| panic!("construit sans accord")).is_err());
        let e = send_now(d.path(), "http://exemple.invalid/", NOW, || true, since).unwrap_err();
        assert!(e.contains("non sécurisée"), "{e}");
    }

    #[test]
    fn withdrawing_drops_the_past() {
        let d = tempfile::tempdir().unwrap();
        preview(d.path(), NOW, since).unwrap();
        discard(d.path(), NOW + 5).unwrap();
        assert!(!std::fs::read_to_string(file(d.path())).unwrap().contains("compteurs"));
        assert_eq!(preview(d.path(), NOW + 50, since).unwrap().signatures, NOW + 5);
    }
}
