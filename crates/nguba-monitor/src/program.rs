//! Fiche d'un programme signalé, et ce que l'utilisateur peut en faire.
//!
//! Une alerte seule ne dit pas quoi décider. [`inspect`] rassemble ce qu'il
//! faut savoir (qui l'a signé, d'où il vient, qui le lance, s'il tourne), et en
//! tire un avis en français simple. [`quarantine`] enlève le programme pour de
//! bon, mais de façon récupérable : rien n'est jamais détruit ici.

use nguba_engine::{allow, quarantine::Quarantine, risk, Detection};
use nguba_privacy::{autoruns, processes, signature::Signature};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Au-delà, le fichier n'est pas lu (ni empreinte, ni score).
const MAX_READ: u64 = 300 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct Details {
    pub path: String,
    pub name: String,
    pub exists: bool,
    pub size: u64,
    pub created: Option<u64>,
    pub modified: Option<u64>,
    pub sha256: Option<String>,
    pub signature: Signature,
    pub signature_label: String,
    /// Nom et éditeur écrits dans le fichier par son auteur : non vérifiés.
    pub declared_product: Option<String>,
    pub declared_company: Option<String>,
    pub risk_score: Option<u32>,
    pub risk_reasons: Vec<String>,
    /// Règles qui reconnaissent ce fichier comme malveillant.
    pub detections: Vec<Detection>,
    pub processes: Vec<processes::Process>,
    /// Bibliothèques que ces processus exécutent (rundll32, regsvr32).
    pub libraries: Vec<String>,
    pub startup: Vec<autoruns::Entry>,
    pub allowed: bool,
    /// Pourquoi Nguba refuse de l'arrêter ou de le mettre en quarantaine.
    pub refusal: Option<String>,
    pub advice: Advice,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Advice {
    /// `danger`, `suspect`, `unknown`, `ok`.
    pub level: &'static str,
    pub title: String,
    pub text: String,
    /// Action conseillée : `quarantine`, `library` ou aucune.
    pub action: Option<&'static str>,
}

/// Fichier dont il est vraiment question : la bibliothèque quand la commande
/// passe par rundll32, sinon le programme.
pub fn subject(image: &str, cmdline: &str) -> String {
    match nguba_behavior::exploit::hosted_library(cmdline) {
        Some((lib, _)) if is_absolute(&lib) => lib,
        _ => image.to_string(),
    }
}

fn is_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    Path::new(p).is_absolute() || b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/')
}

fn base(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

fn under_windows(path: &str) -> bool {
    let l = path.replace('/', "\\").to_lowercase();
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase();
    l.starts_with(&format!("{root}\\")) || l.starts_with(r"c:\windows\")
}

/// Raison de ne pas toucher à ce fichier, même si l'utilisateur le demande.
fn refusal(path: &str, sig: &Signature) -> Option<String> {
    if !is_absolute(path) || path.split(['\\', '/']).any(|c| c == "..") {
        return Some("chemin incomplet".into());
    }
    if under_windows(path) {
        return Some("il fait partie du dossier de Windows : l'enlever pourrait empêcher l'ordinateur de démarrer".into());
    }
    let own = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf));
    let inside = |d: &Path| {
        let (p, d) = (path.replace('/', "\\").to_lowercase(), d.to_string_lossy().replace('/', "\\").to_lowercase());
        p.starts_with(&format!("{d}\\"))
    };
    let program_files = std::env::var_os("ProgramFiles").map(|p| PathBuf::from(p).join("NGUBA"));
    if base(path).to_lowercase().starts_with("nguba") && own.iter().chain(program_files.iter()).any(|d| inside(d)) {
        return Some("c'est un programme de Nguba".into());
    }
    if sig.publisher().is_some_and(|p| p.to_lowercase().starts_with("microsoft")) {
        return Some("il est signé par Microsoft".into());
    }
    None
}

/// Ce que l'on sait, réduit à ce qui sert à donner un avis.
struct Facts<'a> {
    path: &'a str,
    signature: &'a Signature,
    exists: bool,
    detected: bool,
    hidden_library: bool,
    libraries: &'a [String],
    score: Option<u32>,
    /// Un modèle d'apprentissage est très sûr de lui (voir `RiskReport::review`).
    review: bool,
    /// Reconnu seulement comme outil douteux (activateur pirate...).
    tool: bool,
    /// Signature valide, accusé seulement par des règles imprécises (voir `hold_back`).
    false_alarm: bool,
    allowed: bool,
}

fn advise(f: &Facts) -> Advice {
    let a = |level, title: &str, text: String, action| Advice { level, title: title.into(), text, action };
    if !f.exists {
        return a("unknown", "Ce fichier n'est plus là", "Il a été supprimé, déplacé ou mis en quarantaine. Regardez dans la quarantaine s'il s'y trouve.".into(), None);
    }
    if f.allowed {
        return a("ok", "Autorisé par vous", "Vous avez déclaré que ce programme est à vous. Nguba le signale seulement s'il se comporte comme un rançongiciel, sans l'arrêter.".into(), None);
    }
    if f.false_alarm {
        let who = match f.signature {
            Signature::Signed { publisher, .. } => publisher.as_str(),
            _ => "son éditeur",
        };
        return a("ok", "Fausse alerte probable", format!("Une règle peu précise reconnaît ce fichier, mais la signature de {who} est valide : il n'a pas été modifié depuis sa publication. Laissez-le en place si vous utilisez un logiciel de cet éditeur."), None);
    }
    if f.tool {
        return a("suspect", "Outil à risque", "Ce n'est pas forcément un virus, mais ce genre d'outil en installe souvent un. Mettez-le en quarantaine, puis lancez une analyse complète.".into(), Some("quarantine"));
    }
    if f.detected {
        return a("danger", "Programme malveillant connu", "Une signature de Nguba reconnaît ce fichier. Mettez-le en quarantaine.".into(), Some("quarantine"));
    }
    if f.hidden_library {
        return a("danger", "Très probablement indésirable", "Son nom semble tiré au sort et il se cache derrière un outil de Windows. Mettez-le en quarantaine, puis lancez une analyse complète.".into(), Some("quarantine"));
    }
    if under_windows(f.path) && !matches!(f.signature, Signature::Invalid { .. }) {
        return match f.libraries {
            [] => a("ok", "Outil de Windows", "Ce programme est fourni avec Windows. S'il est signalé, c'est pour la façon dont un autre programme l'a utilisé : regardez dans l'alerte qui l'a lancé.".into(), None),
            l => a("unknown", "Outil de Windows qui en lance un autre", format!("Ce programme est fourni avec Windows, mais il exécute « {} ». C'est ce fichier qu'il faut examiner.", base(&l[0])), Some("library")),
        };
    }
    if let Signature::Signed { publisher, .. } = f.signature {
        return a("ok", "Éditeur vérifié", format!("La signature de {publisher} est valide : le fichier n'a pas été modifié depuis sa publication. Si vous n'utilisez pas ce logiciel, désinstallez-le depuis les Paramètres de Windows."), None);
    }
    if matches!(f.signature, Signature::Invalid { .. }) || f.score.is_some_and(|s| s >= risk::HIGH) {
        return a("suspect", "Suspect", "Si vous ne l'avez pas installé vous-même, mettez-le en quarantaine : vous pourrez le restaurer. Si c'est votre propre logiciel, autorisez-le.".into(), Some("quarantine"));
    }
    if f.review {
        return a("suspect", "À vérifier", "Personne n'a signé ce programme, et il ressemble beaucoup à des logiciels malveillants connus. Si vous ne l'avez pas installé vous-même, mettez-le en quarantaine : vous pourrez le restaurer. Si c'est votre propre logiciel, autorisez-le.".into(), Some("quarantine"));
    }
    a("unknown", "Éditeur inconnu", "Rien ne prouve qu'il est dangereux, mais personne ne l'a signé. Si son nom ou son dossier ne vous dit rien, mettez-le en quarantaine : vous pourrez le restaurer si un logiciel cesse de marcher.".into(), None)
}

fn secs(t: std::io::Result<std::time::SystemTime>) -> Option<u64> {
    t.ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

fn starts(e: &autoruns::Entry, path: &str) -> bool {
    e.image.as_deref().is_some_and(|i| i.replace('/', "\\").eq_ignore_ascii_case(&path.replace('/', "\\")))
}

/// Rassemble tout ce que l'on sait de `path`. `scan` : règles à appliquer au contenu.
pub fn inspect(path: &str, data_dir: &Path, scan: impl Fn(&[u8]) -> Vec<Detection>) -> Details {
    let p = Path::new(path);
    let meta = std::fs::metadata(p).ok().filter(|m| m.is_file());
    let data = meta.as_ref().filter(|m| m.len() <= MAX_READ).and_then(|_| std::fs::read(p).ok());
    let signature = nguba_privacy::signature::check_cached(p);
    let sha256 = data.as_deref().map(nguba_engine::sha256_hex);
    let folder = p.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
    let report = data.as_deref().and_then(|d| risk::assess_bytes(base(path), &folder, d));
    let detections = data.as_deref().map(&scan).unwrap_or_default();
    let identity = data.as_deref().and_then(risk::declared_identity);
    let processes: Vec<_> = processes::list().into_iter().filter(|x| x.runs(path)).collect();
    let mut libraries: Vec<String> = processes.iter().filter_map(|x| x.library()).filter(|l| is_absolute(l) && !l.eq_ignore_ascii_case(path) && !under_windows(l)).collect();
    libraries.sort();
    libraries.dedup();
    let startup: Vec<_> = autoruns::list().into_iter().filter(|e| starts(e, path)).collect();
    let allowed = sha256.as_deref().is_some_and(|h| allow::contains(data_dir, h));
    let hidden_library = processes.iter().map(|x| x.command.as_str()).chain(startup.iter().map(|e| e.command.as_str())).any(|c| {
        nguba_behavior::exploit::disguised_library(c).is_some_and(|l| l.eq_ignore_ascii_case(path))
    }) && !signature.is_trusted();
    // Un score élevé dû seulement à l'absence de signature reste un indice : voir `risk`.
    let score = report.as_ref().map(|r| r.score);
    let advice = advise(&Facts {
        path,
        signature: &signature,
        exists: meta.is_some(),
        detected: !detections.is_empty(),
        hidden_library,
        libraries: &libraries,
        score,
        review: report.as_ref().is_some_and(|r| r.review),
        tool: !detections.is_empty() && detections.iter().all(Detection::is_tool),
        false_alarm: crate::hold_back(p, &detections).is_some_and(|h| h.kind == crate::HeldKind::LikelyFalse),
        allowed,
    });
    Details {
        path: path.into(),
        name: base(path).into(),
        exists: meta.is_some(),
        size: meta.as_ref().map(|m| m.len()).unwrap_or(0),
        created: meta.as_ref().and_then(|m| secs(m.created())),
        modified: meta.as_ref().and_then(|m| secs(m.modified())),
        sha256,
        signature_label: signature.label(),
        refusal: refusal(path, &signature),
        signature,
        declared_product: identity.as_ref().map(|i| i.0.clone()).filter(|s| !s.is_empty()),
        declared_company: identity.map(|i| i.1).filter(|s| !s.is_empty()),
        risk_score: score,
        risk_reasons: report.map(|r| r.reasons.into_iter().filter(|x| x.points > 0).map(|x| x.text).collect()).unwrap_or_default(),
        detections,
        processes,
        libraries,
        startup,
        allowed,
        advice,
    }
}

fn check(path: &str) -> Result<(), String> {
    match refusal(path, &nguba_privacy::signature::check(Path::new(path))) {
        Some(why) => Err(format!("Nguba ne touche pas à « {} » : {why}.", base(path))),
        None => Ok(()),
    }
}

/// Arrête tous les processus qui exécutent `path`. Renvoie ce qui a été fait.
pub fn stop(path: &str) -> Result<Vec<String>, String> {
    check(path)?;
    Ok(stop_all(path))
}

fn stop_all(path: &str) -> Vec<String> {
    processes::allow_stopping_others();
    let own = std::process::id();
    processes::list()
        .into_iter()
        .filter(|p| p.pid != own && p.runs(path))
        .map(|p| match processes::kill(p.pid) {
            Ok(()) => format!("{} arrêté (processus {})", p.name, p.pid),
            Err(e) => format!("{} non arrêté (processus {}) : {e}", p.name, p.pid),
        })
        .collect()
}

/// Désactive ce qui relance `path`, l'arrête, puis met le fichier en
/// quarantaine. L'ordre compte : une tâche planifiée le relancerait aussitôt.
/// Tout se défait : « Restaurer » dans la quarantaine, et l'écran « Démarrage ».
pub fn quarantine(path: &str, quarantine_dir: &Path) -> Result<Vec<String>, String> {
    check(path)?;
    let p = Path::new(path);
    if !p.is_file() {
        return Err("Ce fichier n'existe plus.".into());
    }
    let mut done = Vec::new();
    for e in autoruns::list().into_iter().filter(|e| e.enabled && starts(e, path)) {
        if !e.can_toggle {
            done.push(format!("démarrage automatique « {} » à retirer à la main ({})", e.name, e.location));
            continue;
        }
        match autoruns::set_enabled(&e.id, false) {
            Ok(()) => done.push(format!("démarrage automatique « {} » désactivé", e.name)),
            Err(err) => done.push(format!("démarrage automatique « {} » non désactivé : {err}", e.name)),
        }
    }
    let det = Detection { rule: "Mis en quarantaine par vous".into(), namespace: "user".into(), description: None, author: None };
    let q = Quarantine::open(quarantine_dir).map_err(|e| format!("quarantaine inaccessible : {e}"))?;
    // Le fichier peut rester verrouillé un court instant après l'arrêt.
    let mut last = String::new();
    for i in 0..10 {
        done.extend(stop_all(path));
        match q.add(p, std::slice::from_ref(&det)) {
            Ok(e) => {
                done.push(format!("fichier mis en quarantaine (id {})", e.id));
                return Ok(done);
            }
            Err(e) => last = e.to_string(),
        }
        if i < 9 {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
    }
    done.push(format!("fichier encore en place : {last}. Redémarrez l'ordinateur, puis recommencez"));
    Err(done.join(" ; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DLL: &str = r"C:\Program Files (x86)\qNxeSN\qNxeSN.dll";
    const RUNDLL: &str = r"C:\Windows\System32\rundll32.exe";

    fn facts<'a>(path: &'a str, signature: &'a Signature) -> Facts<'a> {
        Facts { path, signature, exists: true, detected: false, hidden_library: false, libraries: &[], score: None, review: false, tool: false, false_alarm: false, allowed: false }
    }

    #[test]
    fn the_library_is_the_subject_not_rundll32() {
        assert_eq!(subject(RUNDLL, &format!("rundll32.exe \"{DLL}\",qNxeSN")), DLL);
        assert_eq!(subject(RUNDLL, "rundll32.exe shell32.dll,Control_RunDLL"), RUNDLL);
        assert_eq!(subject(r"C:\x\a.exe", ""), r"C:\x\a.exe");
    }

    #[test]
    fn advice_follows_the_evidence() {
        let signed = Signature::Signed { publisher: "Exemple SA".into(), catalog: false };
        let none = Signature::Unsigned;
        assert_eq!(advise(&facts(DLL, &none)).level, "unknown");
        assert_eq!(advise(&Facts { hidden_library: true, ..facts(DLL, &none) }).action, Some("quarantine"));
        assert_eq!(advise(&Facts { score: Some(60), ..facts(DLL, &none) }).level, "suspect");
        assert_eq!(advise(&Facts { review: true, ..facts(DLL, &none) }).title, "À vérifier");
        assert_eq!(advise(&Facts { review: true, ..facts(r"C:\x\a.exe", &signed) }).level, "ok");
        assert_eq!(advise(&Facts { tool: true, detected: true, ..facts(r"C:\x\a.exe", &none) }).title, "Outil à risque");
        let alarm = advise(&Facts { tool: true, detected: true, false_alarm: true, ..facts(r"C:\x\a.exe", &signed) });
        assert!(alarm.level == "ok" && alarm.title == "Fausse alerte probable" && alarm.text.contains("Exemple SA"));
        assert_eq!(advise(&facts(r"C:\x\a.exe", &signed)).level, "ok");
        // Une signature valide n'innocente pas un fichier reconnu comme malveillant.
        assert_eq!(advise(&Facts { detected: true, ..facts(r"C:\x\a.exe", &signed) }).level, "danger");
        let libs = [DLL.to_string()];
        assert_eq!(advise(&Facts { libraries: &libs, ..facts(RUNDLL, &signed) }).action, Some("library"));
        assert_eq!(advise(&Facts { allowed: true, score: Some(90), ..facts(DLL, &none) }).level, "ok");
    }

    #[test]
    fn windows_microsoft_and_nguba_are_never_touched() {
        let none = Signature::Unsigned;
        assert!(refusal(RUNDLL, &none).is_some());
        assert!(refusal("c:/windows/system32/a.dll", &none).is_some());
        assert!(refusal(r"C:\Program Files\..\Windows\a.dll", &none).is_some());
        assert!(refusal("a.exe", &none).is_some());
        let ms = Signature::Signed { publisher: "Microsoft Corporation".into(), catalog: false };
        assert!(refusal(r"C:\Program Files\Office\winword.exe", &ms).is_some());
        assert!(refusal(DLL, &none).is_none());
        // Un faux « nguba » posé ailleurs peut être enlevé.
        assert!(refusal(r"C:\Users\a\Downloads\nguba.exe", &none).is_none());
    }

    #[test]
    fn quarantine_keeps_a_recoverable_copy() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("outil.exe");
        std::fs::write(&f, b"contenu").unwrap();
        let q = d.path().join("q");
        let done = quarantine(&f.to_string_lossy(), &q).unwrap();
        assert!(!f.exists(), "{done:?}");
        let v = Quarantine::open(&q).unwrap();
        let e = v.list().unwrap().remove(0);
        v.restore(&e.id, None).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"contenu");
        assert!(quarantine(&d.path().join("absent.exe").to_string_lossy(), &q).is_err());
    }

    #[test]
    fn details_describe_an_unknown_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("inconnu.exe");
        std::fs::write(&f, b"MZ rien").unwrap();
        let hit = |_: &[u8]| vec![Detection { rule: "R".into(), namespace: "n".into(), description: None, author: None }];
        let x = inspect(&f.to_string_lossy(), d.path(), |_| vec![]);
        assert!(x.exists && x.size == 7 && x.sha256.is_some() && !x.allowed);
        assert_eq!(inspect(&f.to_string_lossy(), d.path(), hit).advice.level, "danger");
        assert!(!inspect(&d.path().join("rien").to_string_lossy(), d.path(), |_| vec![]).exists);
    }
}
