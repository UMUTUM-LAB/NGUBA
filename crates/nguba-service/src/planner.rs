//! Analyses automatiques du service : analyse planifiée (avec rattrapage si
//! l'ordinateur était éteint) et analyse des clés USB / disques branchés.

use crate::Sink;
use nguba_engine::quarantine::Quarantine;
use nguba_engine::targets::{self, Kind};
use nguba_engine::big::Coverage;
use nguba_engine::{Engine, ScanEvent};
use nguba_monitor::config::{data_dir, Config, Schedule};
use nguba_monitor::{now_secs, MonitorEvent};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Fréquence de détection des disques branchés.
const DRIVE_POLL: Duration = Duration::from_secs(3);
/// Fréquence de relecture de la configuration et de l'échéance planifiée.
const SCHEDULE_POLL: Duration = Duration::from_secs(30);

#[derive(Clone, Serialize, Deserialize, Default)]
struct State {
    /// Dernière analyse planifiée (secondes Unix).
    last_run: u64,
    /// Réglage en vigueur lors de `last_run` : un nouveau réglage repart de zéro
    /// (pas d'analyse surprise juste après l'avoir changé).
    signature: String,
    /// Empreintes déjà signalées « à vérifier » au démarrage automatique : une
    /// seule alerte par fichier, pas une à chaque allumage.
    #[serde(default)]
    reviewed: Vec<String>,
}

fn state_path() -> PathBuf {
    data_dir().join("schedule-state.json")
}

fn signature(s: &Schedule) -> String {
    format!("{}|{}|{}|{}|{}", s.kind, s.frequency, s.weekday, s.hour, s.minute)
}

/// Heure locale : (secondes depuis minuit, jour 1 = lundi ... 7 = dimanche).
#[cfg(windows)]
pub fn local_clock() -> (u64, u8) {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut t = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut t) };
    let wd = if t.wDayOfWeek == 0 { 7 } else { t.wDayOfWeek as u8 };
    (t.wHour as u64 * 3600 + t.wMinute as u64 * 60 + t.wSecond as u64, wd)
}

#[cfg(not(windows))]
pub fn local_clock() -> (u64, u8) {
    let now = now_secs();
    // 1er janvier 1970 = jeudi (4).
    (now % 86400, (((now / 86400) + 3) % 7 + 1) as u8)
}

/// Faut-il lancer l'analyse planifiée maintenant ? Met à jour l'état si besoin.
fn schedule_due(s: &Schedule, state: &mut State, now: u64) -> bool {
    if !s.enabled || s.validate().is_err() {
        return false;
    }
    let sig = signature(s);
    // Dernière analyse « dans le futur » : l'horloge a été fausse un moment. Sans
    // cela, plus aucune analyse n'aurait lieu avant cette date.
    if state.signature != sig || state.last_run > now + 86_400 {
        state.last_run = now;
        state.signature = sig;
        return false;
    }
    let (secs, wd) = local_clock();
    state.last_run < s.last_slot(now, secs, wd)
}

pub struct Planner {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Planner {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }
}

pub fn start(cfg_path: PathBuf, sink: Sink) -> Planner {
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let thread = std::thread::spawn(move || run(cfg_path, sink, stop2));
    Planner { stop, thread: Some(thread) }
}

fn run(cfg_path: PathBuf, sink: Sink, stop: Arc<AtomicBool>) {
    let mut cfg = Config::load_or_default(&cfg_path);
    let mut known: HashSet<PathBuf> = HashSet::new();
    let _ = targets::new_drives(&mut known); // les disques déjà présents ne sont pas « branchés »
    let mut state: State = std::fs::read(state_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut last_check = Instant::now();
    // Déjà installé avant Nguba, ou avant cette version : à chercher dès le démarrage.
    let entries = nguba_privacy::autoruns::list();
    report_hidden_libraries(&entries, &sink);
    if report_risky_autostart(&entries, &cfg, &mut state, &sink) {
        save_state(&state);
    }
    let mut usb_threads: Vec<JoinHandle<()>> = Vec::new();
    // À part aussi : une analyse complète dure des heures, pendant lesquelles une
    // clé USB branchée doit quand même être analysée.
    let mut planned: Option<JoinHandle<()>> = None;
    loop {
        std::thread::park_timeout(DRIVE_POLL);
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // Disques branchés.
        let fresh = targets::new_drives(&mut known);
        if cfg.usb_autoscan {
            for d in fresh {
                let (cfg, sink, stop) = (cfg.clone(), sink.clone(), stop.clone());
                usb_threads.push(std::thread::spawn(move || {
                    // Laisse Windows finir de monter le disque.
                    std::thread::sleep(Duration::from_secs(2));
                    let reason = format!("disque branché : {}", d.root.display());
                    scan(&cfg, "usb", &reason, std::slice::from_ref(&d.root), nguba_engine::default_threads(), &sink, &stop);
                }));
            }
        }
        usb_threads.retain(|t| !t.is_finished());
        if let Some(t) = planned.take_if(|t| t.is_finished()) {
            let _ = t.join();
            state.last_run = now_secs();
        }
        // Analyse planifiée.
        if planned.is_none() && last_check.elapsed() >= SCHEDULE_POLL {
            last_check = Instant::now();
            cfg = Config::load_or_default(&cfg_path);
            let now = now_secs();
            let before = signature(&cfg.schedule) == state.signature;
            if schedule_due(&cfg.schedule, &mut state, now) {
                let kind = Kind::parse(&cfg.schedule.kind).unwrap_or(Kind::Quick);
                let t = match kind {
                    Kind::Quick => quick_with_autostart(&cfg, &mut state, &sink),
                    Kind::Full => targets::full(),
                };
                // Priorité aux autres programmes : 2 fils seulement pour une analyse planifiée.
                let (cfg, sink, stop) = (cfg.clone(), sink.clone(), stop.clone());
                let mut done = state.clone();
                planned = Some(std::thread::spawn(move || {
                    scan(&cfg, kind.as_str(), "analyse planifiée", &t, 2, &sink, &stop);
                    // Tout de suite : un arrêt juste après ne doit pas la faire recommencer.
                    done.last_run = now_secs();
                    save_state(&done);
                }));
            } else if !before {
                save_state(&state);
            }
        }
    }
    for t in usb_threads {
        let _ = t.join();
    }
    if let Some(t) = planned {
        let _ = t.join();
    }
}

fn save_state(s: &State) {
    if let Ok(b) = serde_json::to_vec(s) {
        let _ = std::fs::write(state_path(), b);
    }
}

/// Analyse rapide, avec en plus ce qui démarre tout seul sans être visible sous
/// son vrai nom : tâches planifiées, services, et bibliothèques lancées par
/// rundll32 (sinon seul rundll32, signé par Microsoft, serait analysé).
fn quick_with_autostart(cfg: &Config, state: &mut State, sink: &Sink) -> Vec<PathBuf> {
    let mut t = targets::quick(true);
    let entries = nguba_privacy::autoruns::list();
    report_hidden_libraries(&entries, sink);
    if report_risky_autostart(&entries, cfg, state, sink) {
        save_state(state);
    }
    for e in &entries {
        if let Some(p) = e.image.as_ref().map(PathBuf::from).filter(|p| p.is_file()) {
            if !t.iter().any(|d| p.starts_with(d)) {
                t.push(p);
            }
        }
    }
    t
}

/// Signale les bibliothèques cachées derrière rundll32 dans les démarrages automatiques.
fn report_hidden_libraries(entries: &[nguba_privacy::autoruns::Entry], sink: &Sink) {
    use nguba_behavior::exploit;
    for e in entries.iter().filter(|e| e.enabled) {
        let Some(path) = exploit::disguised_library(&e.command) else { continue };
        let mut finding = exploit::hidden_library_finding(&path);
        finding.explanation.push_str(&format!(" Il démarre tout seul ({} : {}).", if e.source == "task" { "tâche planifiée" } else { "démarrage automatique" }, e.location));
        sink(MonitorEvent::ExploitBehavior {
            time: now_secs(),
            pid: 0,
            image: path,
            cmdline: e.command.clone(),
            parent_pid: 0,
            parent_image: String::new(),
            finding,
            actions: vec!["signalé seulement : rien n'a été arrêté".into()],
        });
    }
}

/// Score de risque de ce qui démarre tout seul, y compris dans Program Files, que
/// la surveillance en temps réel ne couvre pas. Signale seulement. Renvoie `true`
/// si l'état a changé et doit être enregistré.
fn report_risky_autostart(entries: &[nguba_privacy::autoruns::Entry], cfg: &Config, state: &mut State, sink: &Sink) -> bool {
    if !cfg.advanced.risk_scoring {
        return false;
    }
    let alert = cfg.advanced.risk_alert_score.clamp(1, 100);
    let paths: std::collections::BTreeSet<PathBuf> = entries.iter().filter(|e| e.enabled).filter_map(|e| e.image.as_ref().map(PathBuf::from)).filter(|p| p.is_file()).collect();
    let before = state.reviewed.len();
    for path in paths {
        let Some(r) = nguba_monitor::assess_risky(&path, alert) else { continue };
        if state.reviewed.contains(&r.sha256) || nguba_engine::allow::contains(&data_dir(), &r.sha256) {
            continue;
        }
        state.reviewed.push(r.sha256.clone());
        let mut ev = nguba_monitor::risky_event(path, &r, alert, None);
        if let MonitorEvent::RiskyFile { reasons, .. } = &mut ev {
            reasons.push("démarre tout seul avec Windows".into());
        }
        sink(ev);
    }
    state.reviewed.len() != before
}

/// Lance une analyse et publie ses événements (début, menaces, fin).
pub fn scan(cfg: &Config, kind: &str, reason: &str, targets: &[PathBuf], threads: usize, sink: &Sink, stop: &AtomicBool) {
    sink(MonitorEvent::ScanStarted { time: now_secs(), kind: kind.into(), reason: reason.into(), targets: targets.to_vec() });
    let start = Instant::now();
    let data = data_dir();
    let (mut scanned, mut threats, mut errors) = (0u64, 0u64, 0u64);
    let (mut quick_checks, mut partial_reads) = (0u64, 0u64);
    match Engine::load(&data, cfg.extra_rules_dir.as_deref()) {
        Ok(mut engine) => {
            engine.set_max_file_size(cfg.max_file_size_mb.saturating_mul(1024 * 1024));
            if cfg.verdict_cache {
                engine.use_cache_file(&data.join(nguba_engine::cache::FILE_NAME));
            }
            let vault = if cfg.auto_quarantine { Quarantine::open(data.join("Quarantine")).ok() } else { None };
            let excluded = vec![data.clone()];
            engine.scan_targets(targets, &excluded, threads, stop, |ev| match ev {
                ScanEvent::Scanned(r) => {
                    scanned += 1;
                    quick_checks += (r.coverage == Coverage::Quick) as u64;
                    partial_reads += (r.coverage == Coverage::Partial) as u64;
                    if r.is_infected() {
                        let held = nguba_monitor::hold_back(&r.path, &r.detections);
                        threats += held.as_ref().is_none_or(|h| h.kind != nguba_monitor::HeldKind::LikelyFalse) as u64;
                        let (qid, qerr) = match &vault {
                            Some(_) if held.is_some() => (None, held.as_ref().map(|h| h.text.clone())),
                            Some(v) => match v.add(&r.path, &r.detections) {
                                Ok(e) => (Some(e.id), None),
                                Err(e) => (None, Some(e.to_string())),
                            },
                            None => (None, None),
                        };
                        sink(MonitorEvent::Threat {
                            time: now_secs(),
                            path: r.path,
                            sha256: r.sha256,
                            detections: r.detections,
                            quarantine_id: qid,
                            quarantine_error: qerr,
                            held: held.map(|h| h.kind),
                        });
                    }
                }
                ScanEvent::Skipped { .. } => {}
                ScanEvent::Error { .. } => errors += 1,
            });
            engine.save_cache();
        }
        Err(e) => {
            errors += 1;
            sink(MonitorEvent::ScanError { path: data.join("rules"), error: e.to_string() });
        }
    }
    sink(MonitorEvent::ScanFinished {
        time: now_secs(),
        kind: kind.into(),
        reason: reason.into(),
        scanned,
        threats,
        errors,
        seconds: start.elapsed().as_secs_f64(),
        cancelled: stop.load(Ordering::Relaxed),
        quick_checks,
        partial_reads,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un programme suspect qui démarre tout seul est signalé une seule fois,
    /// sans être enlevé ; désactivé, le score de risque ne regarde rien.
    #[test]
    fn risky_autostart_is_reported_once() {
        let dll = std::env::temp_dir().join(format!("nguba-demarrage-{}.dll", std::process::id()));
        std::fs::write(&dll, nguba_engine::risk::synthetic_pe(b".text\0\0\0", &[0x90; 4096], &[])).unwrap();
        let mut entries = nguba_privacy::autoruns::parse_tasks_xml(r"<!-- \x --><Task><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\x.exe</Command></Exec></Actions></Task>");
        entries[0].image = Some(dll.to_string_lossy().into_owned());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let sink: Sink = Arc::new(move |e| s2.lock().unwrap().push(serde_json::to_value(&e).unwrap()));
        let mut cfg = Config::default();
        cfg.advanced.risk_alert_score = 1;
        let mut state = State::default();
        cfg.advanced.risk_scoring = false;
        assert!(!report_risky_autostart(&entries, &cfg, &mut state, &sink));
        cfg.advanced.risk_scoring = true;
        assert!(report_risky_autostart(&entries, &cfg, &mut state, &sink));
        assert!(!report_risky_autostart(&entries, &cfg, &mut state, &sink));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0]["event"], "risky_file");
        assert!(dll.exists());
        std::fs::remove_file(&dll).unwrap();
    }

    #[test]
    fn hidden_library_in_a_scheduled_task_is_reported() {
        let xml = r#"<!-- \qNxeSN --><Task><Triggers><LogonTrigger/></Triggers><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\Windows\system32\rundll32.exe</Command><Arguments>"C:\Program Files (x86)\qNxeSN\qNxeSN.dll",qNxeSN</Arguments></Exec></Actions></Task>"#;
        let entries = nguba_privacy::autoruns::parse_tasks_xml(xml);
        // L'écran « Démarrage » et l'analyse rapide visent la bibliothèque, pas rundll32.
        assert_eq!(entries[0].image.as_deref(), Some(r"C:\Program Files (x86)\qNxeSN\qNxeSN.dll"));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let sink: Sink = Arc::new(move |e| s2.lock().unwrap().push(serde_json::to_value(&e).unwrap()));
        report_hidden_libraries(&entries, &sink);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0]["rule"], "hidden_library");
        assert!(seen[0]["explanation"].as_str().unwrap().contains("tâche planifiée"));
    }

    #[test]
    fn new_schedule_does_not_fire_immediately() {
        let s = Schedule::default();
        let mut st = State::default();
        let now = 2_000_000_000;
        assert!(!schedule_due(&s, &mut st, now));
        assert_eq!(st.last_run, now);
        // Une semaine plus tard, l'échéance quotidienne est dépassée.
        assert!(schedule_due(&s, &mut st, now + 7 * 86400));
        // Horloge partie en 2099 puis corrigée : les analyses reprennent.
        st.last_run = now + 70 * 365 * 86400;
        assert!(!schedule_due(&s, &mut st, now));
        assert!(schedule_due(&s, &mut st, now + 2 * 86400));
        let off = Schedule { enabled: false, ..Schedule::default() };
        assert!(!schedule_due(&off, &mut st, now + 30 * 86400));
    }
}
