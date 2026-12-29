//! Fiche de chaque **application d'intelligence artificielle** de
//! l'ordinateur : ce qu'elle a envoyé, vers où, son accès à la caméra et au
//! micro, sa version et son éditeur.
//!
//! Nguba voit les quantités et les destinations, jamais le contenu : les
//! échanges sont chiffrés.

use crate::capability::Access;
use crate::dnsmap::DnsMap;
use crate::file_name;
use crate::processes::Process;
use crate::signature::{self, Signature};
use crate::usage::UsageFile;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

/// (exécutable, nom affiché).
const APPS: &[(&str, &str)] = &[
    ("claude.exe", "Claude"),
    ("chatgpt.exe", "ChatGPT"),
    ("codex.exe", "Codex"),
    ("copilot.exe", "Copilot"),
    ("m365copilot.exe", "Microsoft 365 Copilot"),
    ("gemini.exe", "Gemini"),
    ("perplexity.exe", "Perplexity"),
    ("cursor.exe", "Cursor"),
    ("windsurf.exe", "Windsurf"),
    ("trae.exe", "Trae"),
    ("kiro.exe", "Kiro"),
    ("zed.exe", "Zed"),
    ("code.exe", "VS Code"),
    ("lm studio.exe", "LM Studio"),
    ("ollama.exe", "Ollama"),
    ("jan.exe", "Jan"),
];

const MAX_PLACES: usize = 12;

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Place {
    pub ip: String,
    /// Nom demandé par l'application pour cette adresse, s'il est connu.
    pub name: Option<String>,
    pub sent: u64,
    pub recv: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AiApp {
    pub name: String,
    /// Programme en cours, sinon le dernier vu sur Internet.
    pub exe: String,
    pub running: bool,
    pub sent: u64,
    pub recv: u64,
    pub last_seen: u64,
    pub places: Vec<Place>,
    /// Accès à la caméra et au micro.
    pub accesses: Vec<Access>,
    pub version: Option<String>,
    pub signature: Option<Signature>,
    /// Conseil pour cette version précise de l'application.
    pub notice: Option<String>,
}

/// Application d'IA correspondant à un programme.
pub fn identify(exe: &str) -> Option<&'static str> {
    let low = exe.to_lowercase().replace('/', "\\");
    let name = APPS.iter().find(|(e, _)| *e == file_name(&low)).map(|(_, n)| *n)?;
    // Claude Code (outil en ligne de commande) porte le même nom que l'application.
    let code = ["\\.local\\", "\\node_modules\\", "\\claude-code\\", "\\.claude\\", "\\winget\\"];
    Some(if name == "Claude" && code.iter().any(|d| low.contains(d)) { "Claude Code" } else { name })
}

/// Application du Microsoft Store (« Claude », « ChatGPT-Desktop »...).
fn identify_store(app: &str) -> Option<&'static str> {
    let low = app.to_lowercase();
    ["Claude", "ChatGPT", "Copilot", "Perplexity"].into_iter().find(|n| low.starts_with(&n.to_lowercase()))
}

/// Regroupe tout ce que Nguba sait déjà, sans rien lire de plus.
pub fn build(usage: Option<&UsageFile>, running: &[Process], accesses: &[Access], dns: &DnsMap) -> Vec<AiApp> {
    let mut apps: BTreeMap<&'static str, AiApp> = BTreeMap::new();
    for p in usage.iter().flat_map(|u| &u.programs) {
        let Some(name) = identify(&p.exe) else { continue };
        let a = apps.entry(name).or_default();
        a.sent += p.sent_internet;
        a.recv += p.recv_internet;
        if a.exe.is_empty() || p.last_seen > a.last_seen {
            a.exe = p.exe.clone();
            a.last_seen = p.last_seen;
        }
        for r in &p.remotes {
            match a.places.iter_mut().find(|x| x.ip == r.ip) {
                Some(x) => {
                    x.sent += r.sent;
                    x.recv += r.recv;
                }
                None => a.places.push(Place { ip: r.ip.clone(), name: asked_name(dns, name, &r.ip), sent: r.sent, recv: r.recv }),
            }
        }
    }
    for exe in running.iter().filter_map(|p| p.image.as_deref()) {
        let Some(name) = identify(exe) else { continue };
        let a = apps.entry(name).or_default();
        if !a.running {
            a.running = true;
            a.exe = exe.to_string();
        }
    }
    for x in accesses {
        let name = if x.packaged { identify_store(&x.app) } else { x.path.as_deref().and_then(identify) };
        let Some(name) = name else { continue };
        let a = apps.entry(name).or_default();
        if a.exe.is_empty() {
            a.exe = x.path.clone().unwrap_or_default();
        }
        // Une application mise à jour change de dossier : seul l'accès le plus récent compte.
        match a.accesses.iter_mut().find(|y| y.capability == x.capability) {
            Some(y) if (x.in_use, x.last_start) > (y.in_use, y.last_start) => *y = x.clone(),
            Some(_) => {}
            None => a.accesses.push(x.clone()),
        }
    }
    let mut out: Vec<AiApp> = apps
        .into_iter()
        .map(|(n, mut a)| {
            a.name = n.into();
            a.places.sort_by_key(|p| std::cmp::Reverse(p.sent + p.recv));
            a.places.truncate(MAX_PLACES);
            a
        })
        .collect();
    out.sort_by_key(|a| (std::cmp::Reverse(a.running), std::cmp::Reverse(a.sent)));
    out
}

fn asked_name(dns: &DnsMap, app: &str, ip: &str) -> Option<String> {
    let ip: std::net::IpAddr = ip.parse().ok()?;
    dns.names.iter().filter(|(_, e)| e.ips.contains(&ip) && e.programs.keys().any(|p| identify(p) == Some(app))).max_by_key(|(_, e)| e.last).map(|(n, _)| n.clone())
}

/// Ajoute la version, l'éditeur et les conseils, lus dans le fichier du programme.
pub fn complete(a: &mut AiApp) {
    let p = Path::new(&a.exe);
    if !p.is_absolute() || !p.is_file() {
        return;
    }
    a.version = crate::owner::file_version(p);
    a.signature = Some(signature::check_cached(p));
    a.notice = notice(&a.name, p);
}

/// Claude pour Windows a contenu en décembre 2026 un essai contre la fraude
/// (« umber-finch ») que son éditeur, Anthropic, a retiré ensuite.
/// Ce n'est pas un virus : une mise à jour suffit.
fn notice(app: &str, exe: &Path) -> Option<String> {
    (app == "Claude" && exe.parent()?.join("resources").join("umber-finch.bin").is_file()).then(|| {
        "Cette version de Claude contient encore un essai contre la fraude (« umber-finch.bin ») que son éditeur, Anthropic, a retiré en décembre 2026. Ce n'est pas un virus. Mettez Claude à jour depuis l'application ou depuis claude.ai/download.".into()
    })
}

/// Fiches de toutes les applications d'IA de cet ordinateur.
pub fn list() -> Vec<AiApp> {
    let mut l = build(crate::read_usage().as_ref(), &crate::processes::list(), &crate::capability::report().accesses, &DnsMap::load(&crate::dnsmap::default_path()));
    l.iter_mut().for_each(complete);
    l
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsmap::NameEntry;
    use crate::usage::{Program, Remote};

    const OLD: &str = r"C:\Users\a\AppData\Local\AnthropicClaude\app-1.0\claude.exe";
    const NEW: &str = r"C:\Users\a\AppData\Local\AnthropicClaude\app-1.1\claude.exe";

    fn prog(exe: &str, sent: u64, last: u64) -> Program {
        Program { exe: exe.into(), name: file_name(exe), sent, sent_internet: sent, last_seen: last, remotes: vec![Remote { ip: "203.0.113.5".into(), sent, recv: 1, last_seen: last }], ..Default::default() }
    }

    fn process(exe: &str) -> Process {
        Process { pid: 1, name: file_name(exe), image: Some(exe.into()), command: String::new(), parent_pid: 0, parent: None }
    }

    #[test]
    fn versions_of_one_application_are_grouped() {
        let u = UsageFile { programs: vec![prog(OLD, 10, 5), prog(NEW, 20, 9), prog(r"C:\x\firefox.exe", 99, 9)], ..Default::default() };
        let mut dns = DnsMap::default();
        dns.names.insert("api.anthropic.com".into(), NameEntry { programs: [(NEW.to_string(), 1)].into(), ips: vec!["203.0.113.5".parse().unwrap()], first: 1, last: 2 });
        let mic = |path: &str, last| Access { capability: "microphone".into(), app: "claude.exe".into(), path: Some(path.into()), packaged: false, last_start: Some(last), last_stop: Some(last + 1), in_use: false, allowed: Some(true) };
        let l = build(Some(&u), &[process(NEW), process(r"C:\Users\a\.local\bin\claude.exe")], &[mic(OLD, 3), mic(NEW, 8)], &dns);
        assert_eq!(l.len(), 2, "{l:?}");
        let c = l.iter().find(|a| a.name == "Claude").unwrap();
        assert!(c.running && c.sent == 30 && c.exe == NEW, "{c:?}");
        assert_eq!(c.places, [Place { ip: "203.0.113.5".into(), name: Some("api.anthropic.com".into()), sent: 30, recv: 2 }]);
        assert!(c.accesses.len() == 1 && c.accesses[0].last_start == Some(8));
        assert!(l.iter().any(|a| a.name == "Claude Code" && a.sent == 0));
    }

    #[test]
    fn nothing_known_gives_no_sheet() {
        assert!(build(None, &[process(r"C:\Windows\explorer.exe")], &[], &DnsMap::default()).is_empty());
    }

    #[test]
    fn notice_only_for_the_affected_claude() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("claude.exe");
        std::fs::create_dir_all(d.path().join("resources")).unwrap();
        assert!(notice("Claude", &exe).is_none());
        std::fs::write(d.path().join("resources/umber-finch.bin"), b"x").unwrap();
        assert!(notice("Claude", &exe).is_some_and(|n| n.contains("pas un virus") && n.contains("à jour")));
        assert!(notice("Cursor", &exe).is_none());
    }
}
