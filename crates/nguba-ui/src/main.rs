//! Interface graphique de NGUBA (Tauri).
//!
//! La fenêtre est une page web (dossier `ui/`) affichée par WebView2. Elle
//! appelle les fonctions Rust marquées `#[tauri::command]` ci-dessous.
//! Les actions qui demandent les droits administrateur (service, quarantaine)
//! lancent les deux autres exécutables avec une demande UAC.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod activity;
mod assistant;
mod background;
mod elevate;
mod offline;
mod intel;
mod manual_scans;
mod shield;
use nguba_engine::quarantine::{Contents, Quarantine};
use nguba_engine::big::Coverage;
use nguba_engine::{Engine, ScanEvent, SkipReason};
use nguba_monitor::config::{data_dir, Config};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, State};

/// État partagé. Le moteur (compilation des règles, plusieurs secondes) est
/// chargé en arrière-plan : la fenêtre s'affiche tout de suite.
struct AppState {
    engine: Arc<std::sync::Mutex<Option<Arc<Engine>>>>,
    engine_error: Arc<std::sync::Mutex<Option<String>>>,
    cancel: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    net_cancel: Arc<AtomicBool>,
    osint: Arc<std::sync::Mutex<Option<Arc<nguba_osint::Osint>>>>,
}

impl AppState {
    fn engine(&self) -> Option<Arc<Engine>> {
        self.engine.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[derive(Serialize)]
struct Status {
    version: &'static str,
    /// `None` tant que les règles se chargent.
    rules: Option<usize>,
    rules_version: Option<u64>,
    engine_error: Option<String>,
    /// "running", "stopped", "starting", "stopping", "not_installed", "unknown"
    service: String,
    watch_paths: Vec<String>,
    auto_quarantine: bool,
    quarantine_count: usize,
    threats_total: usize,
}

#[derive(Serialize, Clone)]
struct Progress {
    scanned: u64,
    threats: u64,
    current: String,
}

#[derive(Serialize, Clone)]
struct Threat {
    path: String,
    rules: Vec<String>,
    sha256: String,
    quarantine_id: Option<String>,
    error: Option<String>,
    /// Laissé en place exprès (voir [`nguba_monitor::hold_back`]).
    held: Option<nguba_monitor::HeldKind>,
}

/// L'analyse de l'interface tourne sans droits d'administrateur : elle ne peut
/// rien enlever de Program Files ni de Windows.
fn quarantine_failure(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        "pas encore enlevé : son dossier est protégé. Cliquez « Que faire ? » puis « Mettre en quarantaine », et Windows demandera votre autorisation".into()
    } else {
        format!("quarantaine impossible : {e}")
    }
}

#[derive(Serialize)]
struct ScanSummary {
    scanned: u64,
    /// Gros fichiers dont seuls le début et la fin ont été lus (vidéos...).
    quick_checks: u64,
    /// Fichiers trop longs pour être lus jusqu'au bout.
    partial_reads: u64,
    /// En ligne seulement (OneDrive, téléphone) : non téléchargés.
    online: u64,
    errors: u64,
    seconds: f64,
    cancelled: bool,
    threats: Vec<Threat>,
    /// Fichiers sains inchangés depuis leur dernière analyse (non relus).
    cached: u64,
}

fn quarantine_dir() -> PathBuf {
    data_dir().join("Quarantine")
}

fn read_config() -> Config {
    let p = data_dir().join("config.json");
    fs::read(&p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Taille maximale lue à la fin du journal (le fichier peut être gros).
const EVENTS_TAIL: u64 = 2 * 1024 * 1024;

/// Lit les lignes « threat » et « behavior » de la fin du journal du service,
/// de la plus récente à la plus ancienne. Ne lit jamais plus de 2 Mo.
fn read_threat_events() -> Vec<serde_json::Value> {
    read_events(&["threat", "behavior", "self_protection", "exploit_behavior", "risky_file", "files_restored", "script_threat", "decoy_touched", "logon_attack", "posture_changed", "learned"], usize::MAX)
}

/// Toutes les analyses connues, les plus récentes d'abord : celles du service
/// (planifiées, clés USB, clé de secours) et celles lancées depuis l'interface.
fn scan_events() -> Vec<serde_json::Value> {
    // Les analyses sont rares : on remonte loin pour couvrir 90 jours.
    let mut v = read_events_tail(&["scan_finished"], usize::MAX, 64 * 1024 * 1024);
    v.extend(manual_scans::list());
    v.sort_by_key(|e| std::cmp::Reverse(e["time"].as_u64().unwrap_or(0)));
    v
}

/// Derniers événements du journal du service dont le type est dans `kinds` (plus récents d'abord).
fn read_events(kinds: &[&str], limit: usize) -> Vec<serde_json::Value> {
    read_events_tail(kinds, limit, EVENTS_TAIL)
}

/// Comme [`read_events`], en remontant de `tail` octets dans le journal.
fn read_events_tail(kinds: &[&str], limit: usize, tail: u64) -> Vec<serde_json::Value> {
    let log = data_dir().join("events.jsonl");
    let mut lines = tail_lines(&log, tail);
    // Le service range le journal quand il dépasse 5 Mo : sans l'ancien, les
    // alertes disparaîtraient de l'écran à ce moment.
    let size = fs::metadata(&log).map(|m| m.len()).unwrap_or(0);
    if size < tail {
        let mut old = tail_lines(&log.with_extension("old.jsonl"), tail - size);
        old.append(&mut lines);
        lines = old;
    }
    let needles: Vec<String> = kinds.iter().map(|k| format!("\"{k}\"")).collect();
    let mut v: Vec<serde_json::Value> = lines
        .iter()
        .filter(|l| needles.iter().any(|n| l.contains(n.as_str())))
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|e| e.get("event").and_then(|x| x.as_str()).is_some_and(|k| kinds.contains(&k)))
        .collect();
    v.reverse();
    v.truncate(limit);
    v
}

/// Lignes entières des `tail` derniers octets d'un fichier (vide s'il manque).
fn tail_lines(path: &std::path::Path, tail: u64) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = fs::File::open(path) else { return Vec::new() };
    let start = f.metadata().map(|m| m.len()).unwrap_or(0).saturating_sub(tail);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = f.take(tail).read_to_end(&mut buf);
    // La première ligne est probablement coupée.
    String::from_utf8_lossy(&buf).lines().skip((start > 0) as usize).map(str::to_string).collect()
}

/// Exécute `f` ; `None` si elle s'est arrêtée sur une erreur imprévue. Pour les
/// surveillances de fond : une donnée inattendue ne doit pas les éteindre sans bruit.
fn survive<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

/// Exécute `f` hors du fil principal : la fenêtre ne gèle jamais.
async fn background<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_status(state: State<'_, AppState>) -> Result<Status, String> {
    let engine = state.engine();
    let engine_error = state.engine_error.lock().unwrap_or_else(|e| e.into_inner()).clone();
    background(move || {
        let cfg = read_config();
        let quarantine_count = Quarantine::open(quarantine_dir())
            .and_then(|q| q.contents())
            .map(|c| c.entries.len() + c.locked.len())
            .unwrap_or(0);
        Status {
            version: env!("CARGO_PKG_VERSION"),
            rules: engine.as_ref().map(|e| e.rule_count()),
            rules_version: engine.as_ref().map(|e| e.rules_version()),
            engine_error,
            service: elevate::service_state(),
            watch_paths: cfg.watch_paths.iter().map(|p| p.display().to_string()).collect(),
            auto_quarantine: cfg.auto_quarantine,
            quarantine_count,
            threats_total: read_threat_events().len(),
        }
    })
    .await
}

#[tauri::command]
async fn recent_events(limit: usize) -> Result<Vec<serde_json::Value>, String> {
    background(move || read_threat_events().into_iter().take(limit).collect()).await
}

// ------------------------------------------- arrêts et redémarrages ----

const OUR_EXES: &[&str] = &["nguba-service.exe", "nguba.exe", "nguba-ui.exe"];

/// Arrêts, redémarrages, écrans bleus et mises à jour de Windows des `days` derniers jours.
#[tauri::command]
async fn system_events(days: u64) -> Result<Vec<nguba_monitor::winevents::SysEvent>, String> {
    background(move || windows_events(days)).await?
}

fn windows_events(days: u64) -> Result<Vec<nguba_monitor::winevents::SysEvent>, String> {
    nguba_monitor::winevents::recent(days.clamp(1, 90), "Nguba", OUR_EXES)
}

/// Explication, après coup, d'une ancienne alerte « protection relancée »
/// (versions qui ne lisaient pas encore le journal de Windows).
#[tauri::command]
async fn explain_old_stop(time: u64) -> Result<serde_json::Value, String> {
    background(move || {
        use nguba_monitor::winevents;
        let now = nguba_monitor::now_secs();
        let days = (now.saturating_sub(time) / 86_400 + 2).min(90);
        let evs = winevents::recent(days, "Nguba", OUR_EXES).unwrap_or_default();
        let evs: Vec<_> = evs.into_iter().filter(|e| e.time + 7200 >= time && e.time <= time + 120).collect();
        // Démarrage de Windows juste avant l'alerte : l'ordinateur avait redémarré.
        let boot = evs.iter().filter(|e| e.kind == "boot" && e.time <= time + 5 && e.time + 900 >= time).map(|e| e.time).max();
        let mut d = match boot {
            Some(b) => winevents::diagnose(b.saturating_sub(60), b, &evs),
            None => winevents::diagnose(time.saturating_sub(120), 0, &evs),
        };
        if d.kind == "service_killed" {
            // Avant la 0.18, un arrêt pour mise à jour ou réparation trop lent
            // laissait le témoin en place : c'est l'explication la plus probable.
            d.severity = "attention";
            d.title = "Arrêt de la protection sans redémarrage de Windows".into();
            d.detail = "Windows n'a enregistré ni redémarrage, ni écran bleu, ni plantage à ce moment. Le plus probable : la protection a été arrêtée pour une mise à jour ou une réparation de l'application, et l'ancienne version l'a pris pour un arrêt forcé. Si vous n'avez rien installé à ce moment, lancez une analyse complète.".into();
        }
        serde_json::json!({ "kind": d.kind, "severity": d.severity, "title": d.title, "detail": d.detail, "cause": d.cause })
    })
    .await
}

/// Cibles d'une analyse : `quick` (dossiers sensibles, démarrage automatique,
/// programmes en cours d'exécution) ou `full` (tous les disques fixes).
#[tauri::command]
async fn scan_targets(kind: String) -> Result<Vec<String>, String> {
    background(move || {
        let t = if kind == "full" { nguba_engine::targets::full() } else { nguba_engine::targets::quick(false) };
        t.into_iter().map(|p| p.display().to_string()).collect()
    })
    .await
}

/// Réglages des analyses automatiques + historique des dernières analyses.
#[tauri::command]
async fn scan_settings() -> Result<serde_json::Value, String> {
    background(|| {
        let cfg = Config::load_or_default(&data_dir().join("config.json"));
        let mut history = read_events(&["scan_started", "scan_finished"], 20);
        history.extend(manual_scans::list().into_iter().rev().take(20));
        history.sort_by_key(|e| std::cmp::Reverse(e["time"].as_u64().unwrap_or(0)));
        serde_json::json!({ "schedule": cfg.schedule, "usb_autoscan": cfg.usb_autoscan, "history": history })
    })
    .await
}

/// Historique des analyses des `days` derniers jours, les plus récentes d'abord.
#[tauri::command]
async fn scan_history(days: u64) -> Result<Vec<serde_json::Value>, String> {
    background(move || {
        let since = nguba_net::now_secs().saturating_sub(days.clamp(1, 90) * 86_400);
        scan_events().into_iter().filter(|e| e["time"].as_u64().unwrap_or(0) >= since).take(500).collect()
    })
    .await
}

/// Enregistre les réglages (en administrateur : la configuration du service est protégée).
#[tauri::command]
async fn save_scan_settings(schedule: String, frequency: String, day: u8, time: String, usb: bool) -> Result<String, String> {
    let ok = ["off", "quick", "full"].contains(&schedule.as_str())
        && ["daily", "weekly"].contains(&frequency.as_str())
        && (1..=7).contains(&day)
        && time.len() == 5
        && time.chars().all(|c| c.is_ascii_digit() || c == ':');
    if !ok {
        return Err("réglage invalide".into());
    }
    let day = day.to_string();
    tauri::async_runtime::spawn_blocking(move || {
        elevate::run_tool(
            "nguba-service.exe",
            &["configure", "--schedule", &schedule, "--frequency", &frequency, "--day", &day, "--time", &time, "--usb", if usb { "on" } else { "off" }],
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn scan(
    app: AppHandle,
    state: State<'_, AppState>,
    targets: Vec<String>,
    quarantine: bool,
    kind: Option<String>,
) -> Result<ScanSummary, String> {
    if targets.is_empty() {
        return Err("Aucun dossier à analyser.".into());
    }
    let Some(engine) = state.engine() else {
        return Err(match state.engine_error.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            Some(e) => format!("Les règles de détection n'ont pas pu être chargées : {e}"),
            None => "Les règles sont encore en cours de chargement, réessayez dans quelques secondes.".into(),
        });
    };
    let cancel = state.cancel.clone();
    let paused = state.paused.clone();
    cancel.store(false, Ordering::Relaxed);
    paused.store(false, Ordering::Relaxed);

    tauri::async_runtime::spawn_blocking(move || {
        let vault = if quarantine { Quarantine::open(quarantine_dir()).ok() } else { None };
        let start = Instant::now();
        let mut last_emit = Instant::now() - Duration::from_secs(1);
        let mut suspects = 0u64; // sans les fausses alertes probables
        let mut sum = ScanSummary { scanned: 0, quick_checks: 0, partial_reads: 0, online: 0, errors: 0, seconds: 0.0, cancelled: false, threats: vec![], cached: 0 };
        let roots: Vec<PathBuf> = targets.iter().map(PathBuf::from).filter(|p| p.exists()).collect();
        let excluded = vec![data_dir()];
        {
            engine.scan_targets(&roots, &excluded, nguba_engine::default_threads(), &cancel, |ev| {
                // Pause : on attend ici (sans consommer de CPU) jusqu'à la reprise ou l'arrêt.
                while paused.load(Ordering::Relaxed) && !cancel.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(200));
                }
                let current = match ev {
                    ScanEvent::Scanned(r) => {
                        sum.scanned += 1;
                        sum.cached += r.cached as u64;
                        sum.quick_checks += (r.coverage == Coverage::Quick) as u64;
                        sum.partial_reads += (r.coverage == Coverage::Partial) as u64;
                        let current = r.path.display().to_string();
                        if r.is_infected() {
                            let held = nguba_monitor::hold_back(&r.path, &r.detections);
                            let (qid, err) = match &vault {
                                Some(_) if held.is_some() => (None, held.as_ref().map(|h| h.text.clone())),
                                Some(v) => match v.add(&r.path, &r.detections) {
                                    Ok(e) => (Some(e.id), None),
                                    Err(e) => (None, Some(quarantine_failure(&e))),
                                },
                                None => (None, None),
                            };
                            suspects += held.as_ref().is_none_or(|h| h.kind != nguba_monitor::HeldKind::LikelyFalse) as u64;
                            sum.threats.push(Threat {
                                path: current.clone(),
                                rules: r.detections.iter().map(|d| d.rule.clone()).collect(),
                                sha256: r.sha256,
                                quarantine_id: qid,
                                error: err,
                                held: held.map(|h| h.kind),
                            });
                        }
                        current
                    }
                    ScanEvent::Skipped { path, why, .. } => {
                        match why {
                            SkipReason::OnlineOnly => sum.online += 1,
                            SkipReason::NotAFile => {}
                        }
                        path.display().to_string()
                    }
                    ScanEvent::Error { path, .. } => {
                        sum.errors += 1;
                        path.display().to_string()
                    }
                };
                if last_emit.elapsed() > Duration::from_millis(120) {
                    last_emit = Instant::now();
                    let _ = app.emit("scan-progress", Progress { scanned: sum.scanned, threats: suspects, current });
                }
            });
        }
        sum.cancelled = cancel.load(Ordering::Relaxed);
        sum.seconds = start.elapsed().as_secs_f64();
        if let Err(e) = manual_scans::record(&manual_scans::entry(kind.as_deref(), &targets, &sum)) {
            eprintln!("historique des analyses non enregistré : {e}");
        }
        sum
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) {
    state.cancel.store(true, Ordering::Relaxed);
    state.paused.store(false, Ordering::Relaxed);
}

/// Met l'analyse manuelle en pause (`true`) ou la reprend (`false`).
#[tauri::command]
fn pause_scan(state: State<'_, AppState>, paused: bool) {
    state.paused.store(paused, Ordering::Relaxed);
}

/// Ligne de l'écran Quarantaine. `original_path` vide = emplacement inconnu.
#[derive(serde::Serialize)]
struct QuarantineRow {
    id: String,
    original_path: String,
    rules: Vec<String>,
    quarantined_at: u64,
    /// Empreinte et taille (vides si la fiche est illisible).
    sha256: String,
    size: u64,
    /// Fiche illisible sans droits d'administrateur.
    locked: bool,
}

/// Lignes à afficher, de la plus récente à la plus ancienne. Les éléments
/// illisibles (service antérieur à la 0.24.1) sont complétés par le journal,
/// que l'utilisateur peut lire.
fn quarantine_rows(c: Contents, events: &[serde_json::Value]) -> Vec<QuarantineRow> {
    let mut rows: Vec<QuarantineRow> = c
        .entries
        .into_iter()
        .map(|e| QuarantineRow { id: e.id, original_path: e.original_path.display().to_string(), rules: e.rules, quarantined_at: e.quarantined_at, sha256: e.sha256, size: e.size, locked: false })
        .collect();
    rows.extend(c.locked.into_iter().map(|l| {
        let ev = events.iter().find(|e| e.get("quarantine_id").and_then(|q| q.as_str()) == Some(l.id.as_str()));
        QuarantineRow {
            original_path: ev.and_then(|e| e.get("path")?.as_str()).unwrap_or_default().to_string(),
            rules: ev
                .and_then(|e| e.get("detections")?.as_array())
                .map(|d| d.iter().filter_map(|x| Some(x.get("rule")?.as_str()?.to_string())).collect())
                .unwrap_or_default(),
            quarantined_at: l.quarantined_at,
            sha256: String::new(),
            size: 0,
            id: l.id,
            locked: true,
        }
    }));
    rows.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at).then(b.id.cmp(&a.id)));
    rows
}

#[tauri::command]
async fn list_quarantine() -> Result<Vec<QuarantineRow>, String> {
    background(|| {
        let c = Quarantine::open(quarantine_dir()).and_then(|q| q.contents()).map_err(|e| e.to_string())?;
        let events = if c.locked.is_empty() { Vec::new() } else { read_threat_events() };
        Ok(quarantine_rows(c, &events))
    })
    .await?
}

/// Fichiers restaurés que l'utilisateur a autorisés.
#[tauri::command]
async fn list_allowed() -> Result<Vec<nguba_engine::allow::Allowed>, String> {
    background(|| nguba_engine::allow::list(&data_dir())).await
}

/// `action` : "restore", "delete" ou "disallow" (`id` = SHA-256). Passe par `nguba.exe` en administrateur.
#[tauri::command]
async fn quarantine_action(id: String, action: String) -> Result<String, String> {
    if !matches!(action.as_str(), "restore" | "delete" | "disallow") || id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("Action invalide.".into());
    }
    tauri::async_runtime::spawn_blocking(move || elevate::run_tool("nguba.exe", &["quarantine", &action, &id]))
        .await
        .map_err(|e| e.to_string())?
}

/// Active ou désactive la protection en temps réel (service Windows).
#[tauri::command]
async fn set_protection(enabled: bool) -> Result<String, String> {
    let arg = if enabled { "enable" } else { "disable" };
    tauri::async_runtime::spawn_blocking(move || elevate::run_tool("nguba-service.exe", &[arg]))
        .await
        .map_err(|e| e.to_string())?
}

/// Télécharge les nouvelles règles (en administrateur), puis les recharge.
#[tauri::command]
async fn update_rules(state: State<'_, AppState>) -> Result<String, String> {
    let out = tauri::async_runtime::spawn_blocking(|| elevate::run_tool("nguba.exe", &["update"]))
        .await
        .map_err(|e| e.to_string())??;
    if let Ok(Ok(e)) = background(load_engine).await {
        *state.engine.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(e));
    }
    Ok(out)
}

// ---------------------------------------------- bases de signatures ----

fn count_rules(src: &str) -> usize {
    src.lines()
        .filter(|l| {
            let t = l.trim_start();
            t.starts_with("rule ") || (t.starts_with("global rule ") && !t.starts_with("private"))
        })
        .count()
}

fn mtime_secs(p: &std::path::Path) -> u64 {
    fs::metadata(p).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

/// Tout ce qu'il faut pour la page « Bases de signatures » : chaque base,
/// sa licence, sa version, sa date, ses chiffres, et où elle est rangée.
#[tauri::command]
async fn signature_bases(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    use serde_json::json;
    let engine = state.engine();
    let slot = state.osint.clone();
    background(move || {
        let data = data_dir();
        let cfg = read_config();
        let embedded = nguba_engine::bundle::RuleBundle::embedded();
        let installed = nguba_engine::bundle::load_installed(&data);
        let best = nguba_engine::bundle::best(&data);
        let rules_dir = nguba_engine::bundle::rules_dir(&data);
        let bundle_file = rules_dir.join(nguba_engine::bundle::BUNDLE_FILE);
        let (mut own, mut rl) = (0usize, 0usize);
        for f in &best.files {
            let n = count_rules(&f.source);
            if f.path.starts_with("third_party/reversinglabs") { rl += n } else { own += n }
        }
        let signed_updated = if installed.as_ref().is_some_and(|b| b.version == best.version) { mtime_secs(&bundle_file) } else { 0 };
        let signed = json!({
            "version": best.version,
            "embedded_version": embedded.version,
            "from_update": installed.as_ref().is_some_and(|b| b.version == best.version && b.version > embedded.version),
            "installed_at": signed_updated,
            "url": cfg.update_url.clone().filter(|u| !u.is_empty()).unwrap_or_else(|| nguba_update::DEFAULT_UPDATE_URL.to_string()),
            "parts": [
                { "id": "nguba", "name": "Règles NGUBA", "rules": own, "license": "Apache 2.0", "author": "METSIEM Éric Gabriel",
                  "what": "Fichier de test EICAR et règles propres à NGUBA." },
                { "id": "rl", "name": "ReversingLabs YARA Rules", "rules": rl, "license": "MIT", "author": "ReversingLabs",
                  "what": "Rançongiciels, chevaux de Troie, voleurs de données, outils d'attaque : règles de l'éditeur ReversingLabs, très peu de fausses alertes." },
            ],
        });
        let community: Vec<serde_json::Value> = nguba_engine::sources::COMMUNITY
            .iter()
            .map(|s| {
                let st = nguba_engine::sources::load_state(&data, s.id);
                json!({ "info": s, "state": st, "active": nguba_engine::sources::rules_path(&data, s.id).is_file(),
                        "file": nguba_engine::sources::rules_path(&data, s.id).display().to_string() })
            })
            .collect();
        let osint = osint_db(&slot).status().clone();
        let history: Vec<serde_json::Value> = read_events(&["rules_updated", "sources_updated", "update_failed"], 12);
        json!({
            "engine": { "rules": engine.as_ref().map(|e| e.rule_count()), "version": engine.as_ref().map(|e| e.rules_version()) },
            "community_enabled": cfg.community_rules,
            "update_interval_hours": cfg.update_interval_hours,
            "signed": signed,
            "community": community,
            "excluded": nguba_engine::sources::EXCLUDED,
            "osint": osint,
            "history": history,
            "paths": {
                "data": data.display().to_string(),
                "rules": rules_dir.display().to_string(),
                "sources": nguba_engine::sources::sources_dir(&data).display().to_string(),
                "osint": nguba_osint::default_dir().display().to_string(),
                "quarantine": quarantine_dir().display().to_string(),
            },
        })
    })
    .await
}

/// Ouvre un dossier des bases dans l'Explorateur (liste fermée).
#[tauri::command]
async fn open_bases_folder(which: String) -> Result<(), String> {
    background(move || {
        let data = data_dir();
        let dir = match which.as_str() {
            "rules" => nguba_engine::bundle::rules_dir(&data),
            "sources" => nguba_engine::sources::sources_dir(&data),
            "osint" => nguba_osint::default_dir(),
            "data" => data,
            _ => return Err("dossier refusé".to_string()),
        };
        let target = if dir.exists() { dir } else { data_dir() };
        std::process::Command::new(nguba_engine::trustenv::system_tool("explorer.exe")).arg(&target).spawn().map(|_| ()).map_err(|e| e.to_string())
    })
    .await?
}

/// Active ou retire les bases communautaires (en administrateur).
#[tauri::command]
async fn set_community_rules(state: State<'_, AppState>, enabled: bool) -> Result<String, String> {
    let v = if enabled { "on" } else { "off" };
    let mut out = tauri::async_runtime::spawn_blocking(move || elevate::run_tool("nguba-service.exe", &["configure", "--community-rules", v]))
        .await
        .map_err(|e| e.to_string())??;
    if enabled {
        // Téléchargement tout de suite plutôt qu'à la prochaine vérification.
        out = tauri::async_runtime::spawn_blocking(|| elevate::run_tool("nguba.exe", &["update"])).await.map_err(|e| e.to_string())??;
    }
    if let Ok(Ok(e)) = background(load_engine).await {
        *state.engine.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(e));
    }
    Ok(out)
}

/// Règles compilées mises en cache pour l'utilisateur (%LOCALAPPDATA%) :
/// seul le premier lancement après une mise à jour des règles les compile.
fn rules_cache() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Nguba")
        .join("rules.cache")
}

// ------------------------------------------------------------ réseau ----

use nguba_net::{audit::AuditEntry, connections::Connection, discover::Interface, ops, scope::{Scope, ScopeEntry}};

#[derive(Serialize)]
struct NetOverview {
    interfaces: Vec<Interface>,
    local_networks: Vec<String>,
    scope: Vec<ScopeEntry>,
}

#[derive(Serialize, Clone)]
struct NetProgress {
    phase: &'static str,
    done: u64,
    total: u64,
}

#[tauri::command]
async fn net_overview() -> Result<NetOverview, String> {
    background(|| NetOverview {
        interfaces: nguba_net::discover::interfaces().into_iter().filter(|i| !i.addrs.is_empty()).collect(),
        local_networks: nguba_net::discover::local_networks().iter().map(|n| n.to_string()).collect(),
        scope: Scope::load(&ops::Paths::default().scope).entries,
    })
    .await
}

#[tauri::command]
async fn net_scope_add(target: String, label: String) -> Result<bool, String> {
    background(move || ops::scope_add(&ops::Paths::default(), &target, &label)).await?
}

#[tauri::command]
async fn net_scope_add_local() -> Result<Vec<String>, String> {
    background(|| {
        let p = ops::Paths::default();
        nguba_net::discover::local_networks()
            .into_iter()
            .map(|n| n.to_string())
            .filter(|t| ops::scope_add(&p, t, "Réseau local").unwrap_or(false))
            .collect()
    })
    .await
}

#[tauri::command]
async fn net_scope_remove(target: String) -> Result<bool, String> {
    background(move || ops::scope_remove(&ops::Paths::default(), &target)).await?
}

fn net_emitter(app: AppHandle, phase: &'static str) -> impl Fn(u64, u64) + Sync {
    let last = std::sync::Mutex::new(Instant::now() - Duration::from_secs(1));
    move |done, total| {
        let mut l = last.lock().unwrap_or_else(|e| e.into_inner());
        if l.elapsed() > Duration::from_millis(150) || done == total {
            *l = Instant::now();
            let _ = app.emit("net-progress", NetProgress { phase, done, total });
        }
    }
}

#[tauri::command]
async fn net_discover(app: AppHandle, state: State<'_, AppState>, target: String) -> Result<nguba_net::discover::DiscoverReport, String> {
    let cancel = state.net_cancel.clone();
    cancel.store(false, Ordering::Relaxed);
    background(move || ops::discover(&ops::Paths::default(), &target, &cancel, net_emitter(app, "discover"))).await?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn net_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    target: String,
    ports: String,
    udp: String,
    versions: bool,
    checks: Option<bool>,
    profile: Option<String>,
) -> Result<nguba_net::portscan::ScanReport, String> {
    let cancel = state.net_cancel.clone();
    cancel.store(false, Ordering::Relaxed);
    let profile = profile.filter(|p| !p.is_empty() && p != "perso");
    let req = ops::PortScanRequest { tcp: ports, udp, versions, checks: checks.unwrap_or(true), profile };
    background(move || ops::port_scan(&ops::Paths::default(), &target, &req, &cancel, net_emitter(app, "scan"))).await?
}

#[derive(Serialize)]
struct ProfileInfo {
    name: &'static str,
    what: &'static str,
    tcp: &'static str,
    udp: &'static str,
    versions: bool,
    checks: bool,
    workers: usize,
}

#[tauri::command]
fn net_profiles() -> Vec<ProfileInfo> {
    ops::PROFILES
        .iter()
        .filter_map(|(name, what)| {
            let (tcp, udp, versions, checks, workers, _, _) = ops::profile(name)?;
            Some(ProfileInfo { name, what, tcp, udp, versions, checks, workers })
        })
        .collect()
}

#[tauri::command]
async fn net_history(limit: usize) -> Result<Vec<nguba_net::history::Entry>, String> {
    background(move || nguba_net::history::list(&ops::Paths::default().history).into_iter().take(limit.clamp(1, 300)).collect()).await
}

/// Détail d'un scan enregistré, avec les changements par rapport au précédent de la même cible.
#[tauri::command]
async fn net_history_get(file: String) -> Result<serde_json::Value, String> {
    background(move || {
        let p = ops::Paths::default();
        let path = PathBuf::from(&file);
        // Seuls les fichiers du dossier d'historique sont lus.
        if path.parent() != Some(p.history.as_path()) {
            return Err("fichier hors de l'historique".to_string());
        }
        let snap = nguba_net::history::load(&path).ok_or("scan enregistré illisible")?;
        let prev = nguba_net::history::list(&p.history)
            .into_iter()
            .filter(|e| e.kind == snap.kind && e.target == snap.target && e.time < snap.time)
            .find_map(|e| nguba_net::history::load(&e.file));
        let diff = prev.map(|old| nguba_net::history::diff(&old, &snap));
        Ok(serde_json::json!({ "snapshot": snap, "diff": diff }))
    })
    .await?
}

/// Écrit le rapport HTML (avec les CVE connues) et l'ouvre dans le navigateur.
#[tauri::command]
async fn net_report(file: Option<String>, vulns: bool) -> Result<String, String> {
    background(move || {
        let p = ops::Paths::default();
        let file = file.map(PathBuf::from);
        if let Some(f) = &file {
            if f.parent() != Some(p.history.as_path()) {
                return Err("fichier hors de l'historique".to_string());
            }
        }
        let v = if vulns {
            let items: Vec<_> = ops::report_products(&p, file.as_deref()).into_iter().take(40).collect();
            if items.is_empty() {
                serde_json::Value::Array(Vec::new())
            } else {
                serde_json::to_value(nguba_osint::vulns::check_all(&nguba_osint::default_dir(), &p.audit, &items)).unwrap_or_default()
            }
        } else {
            serde_json::Value::Array(Vec::new())
        };
        let out = nguba_net::user_dir().join("rapports").join(format!("rapport-reseau-{}.html", nguba_net::now_secs()));
        let out = ops::report(&p, file.as_deref(), &v, &out)?;
        let _ = std::process::Command::new(nguba_engine::trustenv::system_tool("rundll32.exe")).arg("url.dll,FileProtocolHandler").arg(&out).spawn();
        Ok(out.display().to_string())
    })
    .await?
}

#[tauri::command]
async fn net_traceroute(target: String, max_hops: Option<u8>) -> Result<nguba_net::traceroute::Trace, String> {
    background(move || ops::traceroute(&ops::Paths::default(), &target, max_hops.unwrap_or(30).clamp(1, 64))).await?
}

#[derive(Serialize)]
struct DevicesView {
    devices: Vec<nguba_net::inventory::Device>,
    new: Vec<nguba_net::inventory::Device>,
    since: u64,
}

/// Inventaire des appareils + nouveaux appareils vus passivement (table ARP, aucun paquet envoyé).
#[tauri::command]
async fn net_devices() -> Result<DevicesView, String> {
    // La surveillance elle-même tourne dans le fil des notifications (une seule
    // observation à la fois) ; ici on lit seulement l'inventaire.
    background(|| {
        let p = ops::Paths::default();
        let inv = nguba_net::inventory::Inventory::load(&p.devices);
        DevicesView { devices: inv.devices, new: Vec::new(), since: inv.since }
    })
    .await
}

// ------------------------------------------------------- réglages et fond ---

#[tauri::command]
async fn ui_settings() -> Result<background::UiSettings, String> {
    background(|| background::UiSettings::load(&background::settings_path())).await
}

#[tauri::command]
async fn ui_settings_save(settings: background::UiSettings) -> Result<(), String> {
    background(move || {
        let _one = activity::SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
        // L'accord d'envoi des activités ne change que par sa propre commande.
        let activity_consent = background::UiSettings::load(&background::settings_path()).activity_consent;
        let settings = background::UiSettings { activity_consent, ..settings };
        settings.save(&background::settings_path()).map_err(|e| e.to_string())?;
        background::set_autostart(settings.autostart);
        Ok(())
    })
    .await?
}

// ------------------------------------------------- mise à jour de l'appli ---

#[derive(Serialize)]
struct AppUpdateInfo {
    current: &'static str,
    available: Option<nguba_update::app::AppRelease>,
    /// Octets déjà téléchargés lors d'un essai interrompu, et total.
    downloaded: (u64, u64),
}

/// Dossier des mises à jour en cours de téléchargement (un dossier par version).
fn app_update_dir() -> PathBuf {
    nguba_net::user_dir().join("app-update")
}

fn update_base() -> String {
    read_config().update_url.filter(|u| !u.is_empty()).unwrap_or_else(|| nguba_update::DEFAULT_UPDATE_URL.to_string())
}

#[tauri::command]
async fn app_update_check() -> Result<AppUpdateInfo, String> {
    background(|| {
        let a = nguba_update::app::check(&update_base(), env!("CARGO_PKG_VERSION"))?;
        let downloaded = a.as_ref().map_or((0, 0), |a| nguba_update::app::downloaded(&a.release, &app_update_dir().join(&a.release.version)));
        Ok(AppUpdateInfo { current: env!("CARGO_PKG_VERSION"), available: a.map(|a| a.release), downloaded })
    })
    .await?
}

/// Télécharge (en reprenant un essai interrompu), vérifie, installe (en administrateur) puis relance l'interface.
#[tauri::command]
async fn app_update_install(app: AppHandle) -> Result<String, String> {
    let app2 = app.clone();
    let (version, install_dir) = background(move || -> Result<(String, PathBuf), String> {
        let base = update_base();
        let a = nguba_update::app::check(&base, env!("CARGO_PKG_VERSION"))?.ok_or("NGUBA est déjà à jour.")?;
        let root = app_update_dir();
        nguba_update::app::remove_other_versions(&root, &a.release.version);
        let staged = root.join(&a.release.version);
        let mut last: Option<std::time::Instant> = None;
        nguba_update::app::download(&base, &a, &staged, |d, t| {
            if d == t || last.is_none_or(|l| l.elapsed() >= Duration::from_millis(250)) {
                last = Some(std::time::Instant::now());
                let _ = app2.emit("app-update-progress", (d, t));
            }
        })?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let install_dir = exe.parent().ok_or("dossier introuvable")?.to_path_buf();
        let args = [
            "app-update".to_string(),
            "--staged".into(),
            admin_arg(&staged.display().to_string())?,
            "--install-dir".into(),
            admin_arg(&install_dir.display().to_string())?,
        ];
        let a2: Vec<&str> = args.iter().map(String::as_str).collect();
        elevate::run_tool("nguba-service.exe", &a2)?;
        Ok((a.release.version, install_dir))
    })
    .await??;
    // Relance la nouvelle interface (elle attend que celle-ci se ferme).
    let _ = std::process::Command::new(install_dir.join("nguba-ui.exe")).arg("--after-update").spawn();
    let handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(600));
        handle.exit(0);
    });
    Ok(version)
}

#[tauri::command]
fn notify_test(app: AppHandle) -> Result<(), String> {
    use tauri_plugin_notification::NotificationExt;
    app.notification()
        .builder()
        .title("NGUBA")
        .body("Les notifications fonctionnent : vous serez prévenu ici en cas de menace.")
        .show()
        .map_err(|e| e.to_string())
}

/// Fil d'arrière-plan : notifications Windows pour les événements du service
/// et surveillance passive des nouveaux appareils du réseau.
fn start_notifier(app: AppHandle) {
    use tauri_plugin_notification::NotificationExt;
    std::thread::spawn(move || {
        lower_thread_priority();
        let log = data_dir().join("events.jsonl");
        let mut offset = fs::metadata(&log).map(|m| m.len()).unwrap_or(0); // pas de rattrapage du passé
        let mut tick: u64 = 0;
        loop {
            std::thread::sleep(Duration::from_secs(4));
            tick += 1;
            let s = background::UiSettings::load(&background::settings_path());
            let toast = |t: &str, b: &str| {
                let _ = app.notification().builder().title(t).body(b).show();
            };
            let events = background::read_new_lines(&log, &mut offset);
            for (t, b) in background::toasts(&events, &s) {
                toast(&t, &b);
            }
            if !events.is_empty() {
                let _ = app.emit("service-events", events.len());
            }
            if tick % 8 == 1 {
                let new = ops::watch_new_devices(&ops::Paths::default());
                if !new.is_empty() {
                    if s.notifications {
                        let names: Vec<String> = new.iter().map(|d| d.name.clone().map(|n| format!("{} ({n})", d.ip)).unwrap_or_else(|| d.ip.clone())).collect();
                        toast(
                            if new.len() > 1 { "Nouveaux appareils sur votre réseau" } else { "Nouvel appareil sur votre réseau" },
                            &format!(
                                "{}{}. Ouvrez Réseau › Appareils connus pour vérifier.",
                                names[..names.len().min(3)].join(", "),
                                if names.len() > 3 { format!(" et {} de plus", names.len() - 3) } else { String::new() }
                            ),
                        );
                    }
                    let _ = app.emit("devices-new", &new);
                }
            }
        }
    });
}

fn show_main(app: &AppHandle) {
    use tauri::Manager;
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    let open = MenuItem::with_id(app, "open", "Ouvrir NGUBA", true, None::<&str>)?;
    let quick = MenuItem::with_id(app, "quick", "Analyse rapide", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quitter l'interface", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quick, &PredefinedMenuItem::separator(app)?, &quit])?;
    let mut b = TrayIconBuilder::with_id("main")
        .tooltip("NGUBA - protection active")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, ev| match ev.id().as_ref() {
            "open" => show_main(app),
            "quick" => {
                show_main(app);
                let _ = app.emit("tray-action", "quick");
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, ev| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        b = b.icon(icon.clone());
    }
    b.build(app)?;
    Ok(())
}

#[tauri::command]
async fn net_device_set(key: String, label: Option<String>, trusted: bool) -> Result<bool, String> {
    background(move || {
        let p = ops::Paths::default();
        let mut inv = nguba_net::inventory::Inventory::load(&p.devices);
        let label = label.map(|l| l.trim().chars().take(60).collect::<String>());
        let ok = inv.set(&key, label, trusted);
        if ok {
            inv.save(&p.devices).map_err(|e| e.to_string())?;
        }
        Ok(ok)
    })
    .await?
}

#[tauri::command]
fn net_cancel(state: State<'_, AppState>) {
    state.net_cancel.store(true, Ordering::Relaxed);
}

#[tauri::command]
async fn net_connections() -> Result<Vec<Connection>, String> {
    background(nguba_net::connections::list).await
}

// ------------------------------------------------------------------ OSINT ----

/// Bases OSINT chargées (attend le chargement initial si besoin, hors thread principal).
fn osint_db(slot: &std::sync::Mutex<Option<Arc<nguba_osint::Osint>>>) -> Arc<nguba_osint::Osint> {
    if let Some(o) = slot.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return o;
    }
    let o = Arc::new(nguba_osint::Osint::load(&nguba_osint::default_dir()));
    slot.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(o).clone()
}

fn osint_reload(slot: &std::sync::Mutex<Option<Arc<nguba_osint::Osint>>>) -> Arc<nguba_osint::Osint> {
    let o = Arc::new(nguba_osint::Osint::load(&nguba_osint::default_dir()));
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(o.clone());
    o
}

#[tauri::command]
async fn osint_status(state: State<'_, AppState>) -> Result<nguba_osint::Status, String> {
    let slot = state.osint.clone();
    background(move || osint_db(&slot).status().clone()).await
}

/// Télécharge les listes publiques. `full` : aussi les opérateurs (~40 Mo, une minute environ).
#[tauri::command]
async fn osint_update(state: State<'_, AppState>, full: bool) -> Result<Vec<nguba_osint::UpdateItem>, String> {
    let slot = state.osint.clone();
    background(move || {
        let items = nguba_osint::update_audited(&nguba_osint::default_dir(), &ops::Paths::default().audit, full, |_| {});
        osint_reload(&slot);
        items
    })
    .await
}

#[tauri::command]
async fn osint_map(state: State<'_, AppState>, connections: bool, capture: bool) -> Result<nguba_osint::map::ThreatMap, String> {
    let slot = state.osint.clone();
    background(move || {
        let req = nguba_osint::map::MapRequest { connections, capture: capture.then_some(None) };
        nguba_osint::map::collect(&osint_db(&slot), &req)
    })
    .await
}

/// `code` vide ou `auto` : pays des réglages régionaux de Windows.
#[tauri::command]
async fn osint_set_home(state: State<'_, AppState>, code: String) -> Result<nguba_osint::Status, String> {
    let slot = state.osint.clone();
    background(move || {
        let code = code.trim().to_ascii_uppercase();
        let home = match code.as_str() {
            "" | "AUTO" => None,
            c if c.len() == 2 && c.chars().all(|x| x.is_ascii_uppercase()) => Some(c.to_string()),
            _ => return Err("code pays invalide".to_string()),
        };
        nguba_osint::Settings { home }.save(&nguba_osint::default_dir())?;
        Ok(osint_reload(&slot).status().clone())
    })
    .await?
}

#[tauri::command]
async fn osint_lookup(state: State<'_, AppState>, ips: Vec<String>) -> Result<Vec<nguba_osint::IpInfo>, String> {
    let slot = state.osint.clone();
    background(move || {
        let o = osint_db(&slot);
        ips.iter().filter_map(|s| s.parse().ok()).take(2000).map(|ip| o.lookup(ip)).collect()
    })
    .await
}

/// Vulnérabilités connues (NVD + catalogue KEV) des logiciels repérés par un scan.
#[tauri::command]
async fn osint_vulns(items: Vec<(String, String)>) -> Result<Vec<nguba_osint::vulns::ProductVulns>, String> {
    background(move || {
        let items: Vec<_> = items.into_iter().take(40).collect();
        nguba_osint::vulns::check_all(&nguba_osint::default_dir(), &ops::Paths::default().audit, &items)
    })
    .await
}

/// Ouvre la fiche NVD d'une CVE dans le navigateur (seules ces adresses sont acceptées).
#[tauri::command]
async fn open_cve_page(url: String) -> Result<(), String> {
    let id = url.strip_prefix("https://nvd.nist.gov/vuln/detail/").unwrap_or("");
    if !id.starts_with("CVE-") || id.len() > 24 || !id[4..].chars().all(|c| c.is_ascii_digit() || c == '-') {
        return Err("adresse refusée".into());
    }
    std::process::Command::new(nguba_engine::trustenv::system_tool("rundll32.exe")).args(["url.dll,FileProtocolHandler", &url]).spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// Ouvre une page de l'écran « À propos » (liste fermée d'adresses).
#[tauri::command]
async fn open_about_link(id: String) -> Result<(), String> {
    let url = match id.as_str() {
        "repo" => "https://github.com/UMUTUM-LAB/NGUBA",
        "licence" => "https://www.apache.org/licenses/LICENSE-2.0",
        "yarax" => "https://virustotal.github.io/yara-x/",
        "rl" => "https://github.com/reversinglabs/reversinglabs-yara-rules",
        "dbip" => "https://db-ip.com",
        "ne" => "https://www.naturalearthdata.com",
        "nvd" => "https://nvd.nist.gov",
        "kev" => "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "feodo" => "https://feodotracker.abuse.ch",
        "yaraforge" => "https://yarahq.github.io",
        "abuse-terms" => "https://abuse.ch/terms-of-use/",
        "drl" => "https://github.com/SigmaHQ/Detection-Rule-License",
        "tauri" => "https://tauri.app",
        "ember" => "https://github.com/FutureComputing4AI/EMBER2024",
        "sorel" => "https://github.com/sophos/SOREL-20M",
        "whisper" => "https://github.com/ggml-org/whisper.cpp",
        "recovery-key" => "https://aka.ms/myrecoverykey",
        "wespeaker" => "https://github.com/wenet-e2e/wespeaker",
        _ => return Err("adresse refusée".into()),
    };
    std::process::Command::new(nguba_engine::trustenv::system_tool("rundll32.exe")).args(["url.dll,FileProtocolHandler", url]).spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// Ouvre le dossier des listes personnelles dans l'Explorateur.
#[tauri::command]
async fn osint_open_custom(state: State<'_, AppState>) -> Result<(), String> {
    let slot = state.osint.clone();
    background(move || {
        let dir = nguba_osint::default_dir().join(nguba_osint::CUSTOM_DIR);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let readme = dir.join("LISEZMOI.txt");
        if !readme.exists() {
            let _ = std::fs::write(
                &readme,
                "Déposez ici vos listes de blocage (fichiers .txt) : une adresse IP ou un réseau CIDR par ligne,\r\n\
                 lignes commençant par # ignorées. Puis cliquez sur « Actualiser » dans la vue Carte.\r\n",
            );
        }
        osint_reload(&slot);
        std::process::Command::new(nguba_engine::trustenv::system_tool("explorer.exe")).arg(&dir).spawn().map(|_| ()).map_err(|e| e.to_string())
    })
    .await?
}

fn capture_stop_file() -> PathBuf {
    std::env::temp_dir().join(format!("nguba-capture-stop-{}.flag", std::process::id()))
}

fn capture_live_file() -> PathBuf {
    std::env::temp_dir().join(format!("nguba-capture-live-{}.json", std::process::id()))
}

/// Instantané en direct de la capture en cours (`null` tant qu'il n'existe pas).
#[tauri::command]
async fn net_capture_live() -> Result<serde_json::Value, String> {
    background(|| {
        fs::read(capture_live_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(serde_json::Value::Null)
    })
    .await
}

/// Capture avec pktmon : lance `nguba.exe net capture` en
/// administrateur (UAC), avec le périmètre et le journal de cet utilisateur.
#[tauri::command]
async fn net_capture(seconds: u64) -> Result<serde_json::Value, String> {
    let p = ops::Paths::default();
    let stop = capture_stop_file();
    let _ = fs::remove_file(&stop);
    let live = capture_live_file();
    let _ = fs::remove_file(&live);
    let q = |x: &std::path::Path| x.display().to_string();
    let args = vec![
        "net".to_string(),
        "capture".into(),
        "--seconds".into(),
        seconds.clamp(5, 3600).to_string(),
        "--json".into(),
        "--stop-file".into(),
        q(&stop),
        "--live-file".into(),
        q(&live),
        "--scope-file".into(),
        q(&p.scope),
        "--audit-file".into(),
        q(&p.audit),
        "--out-dir".into(),
        q(&nguba_net::capture::default_dir()),
    ];
    let out = background(move || {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        elevate::run_tool("nguba.exe", &a)
    })
    .await?;
    let text = match out {
        Ok(t) => t,
        Err(e) => {
            // Le message d'erreur de la capture est la dernière ligne JSON ou texte.
            let last = e.lines().rev().find_map(|l| serde_json::from_str::<serde_json::Value>(l).ok());
            return Err(last.and_then(|v| v.get("error").and_then(|x| x.as_str()).map(str::to_string)).unwrap_or(e));
        }
    };
    text.lines()
        .rev()
        .find_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok())
        .ok_or_else(|| format!("Réponse inattendue de la capture : {}", text.lines().last().unwrap_or("")))
}

#[tauri::command]
fn net_capture_stop() -> Result<(), String> {
    fs::write(capture_stop_file(), b"stop").map_err(|e| e.to_string())
}

/// pktmon est-il disponible (Windows 10 2004+) ?
#[tauri::command]
fn net_capture_available() -> bool {
    nguba_net::capture::pktmon_path().is_some()
}

#[tauri::command]
async fn net_audit(limit: usize) -> Result<Vec<AuditEntry>, String> {
    background(move || nguba_net::audit::recent(&ops::Paths::default().audit, limit)).await
}

fn load_engine() -> Result<Engine, nguba_engine::EngineError> {
    lower_thread_priority();
    let mut e = Engine::load_cached(&data_dir(), &rules_cache()).or_else(|_| Engine::new())?;
    // Cache des verdicts du service, en lecture seule : les fichiers sains
    // inchangés ne sont pas relus. Les verdicts de la session restent en mémoire.
    let c = nguba_engine::cache::VerdictCache::open_read_only(&data_dir().join(nguba_engine::cache::FILE_NAME), e.fingerprint());
    e.set_cache(Some(Arc::new(c)));
    Ok(e)
}

/// La compilation éventuelle des règles ne doit pas monopoliser le processeur.
#[cfg(windows)]
fn lower_thread_priority() {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL};
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
}

#[cfg(not(windows))]
fn lower_thread_priority() {}

// ---------------------------------------------------------------------------
// Confidentialité : trafic par programme, démarrage, caméra et micro,
// logiciels non signés, pare-feu.
// ---------------------------------------------------------------------------

/// Valeur passée à une commande administrateur. La mise entre guillemets est
/// faite par `elevate::run_tool` (règles de Windows, sans cmd.exe) : ici on
/// refuse seulement ce qui pourrait changer le sens de la commande, à savoir
/// les caractères de contrôle et une valeur qui commence par `-` (elle serait
/// lue comme une option, par exemple `--apply`).
pub(crate) fn admin_arg(s: &str) -> Result<String, String> {
    if s.is_empty() || s.starts_with('-') || s.chars().any(|c| c.is_control()) {
        return Err("valeur refusée (caractère spécial)".into());
    }
    Ok(s.to_string())
}

async fn run_admin(tool: &'static str, args: Vec<String>) -> Result<String, String> {
    background(move || {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        elevate::run_tool(tool, &a)
    })
    .await?
}

/// Trafic par programme relevé par le service (+ signature des exécutables).
#[tauri::command]
async fn privacy_usage() -> Result<serde_json::Value, String> {
    background(|| {
        let Some(mut u) = nguba_privacy::read_usage() else {
            return serde_json::json!({ "available": false, "service": elevate::service_state() });
        };
        u.programs.sort_by_key(|p| std::cmp::Reverse(p.sent + p.recv));
        u.programs.truncate(60);
        let programs: Vec<_> = u.programs.iter().map(|p| nguba_privacy::with_signature(p, Some(p.exe.as_str()))).collect();
        let alerts = read_events(&["new_program_online", "exfiltration_suspected"], 40);
        serde_json::json!({
            "available": true,
            "since": u.since,
            "updated": u.updated,
            "now": nguba_privacy::now_secs(),
            "learning_until": u.learning_until,
            "tick_secs": u.tick_secs,
            "history": u.history,
            "programs": programs,
            "alerts": alerts,
            "settings": Config::load_or_default(&data_dir().join("config.json")).privacy,
        })
    })
    .await
}

/// Seuil de fuite et alertes « nouveau programme » (configuration du service, administrateur).
#[tauri::command]
async fn privacy_save_settings(new_apps: bool, exfil_mb: u64) -> Result<String, String> {
    if !(1..=100_000).contains(&exfil_mb) {
        return Err("seuil invalide".into());
    }
    run_admin(
        "nguba-service.exe",
        vec!["configure".into(), "--new-apps".into(), if new_apps { "on" } else { "off" }.into(), "--exfil-mb".into(), exfil_mb.to_string()],
    )
    .await
}

#[tauri::command]
async fn privacy_startup() -> Result<Vec<serde_json::Value>, String> {
    background(|| {
        nguba_privacy::autoruns::list().iter().map(|e| nguba_privacy::with_signature(e, e.image.as_deref())).collect()
    })
    .await
}

/// Active ou désactive un élément du démarrage. Les éléments de cet
/// utilisateur se règlent directement ; les autres en administrateur.
#[tauri::command]
async fn privacy_startup_set(id: String, enabled: bool) -> Result<String, String> {
    let user = id.starts_with("run|user|") || id.starts_with("startup|user|");
    if user {
        let i = id.clone();
        background(move || nguba_privacy::autoruns::set_enabled(&i, enabled)).await??;
        return Ok(if enabled { "Réactivé." } else { "Désactivé." }.into());
    }
    let action = if enabled { "startup-enable" } else { "startup-disable" };
    run_admin("nguba.exe", vec!["privacy".into(), action.into(), admin_arg(&id)?]).await
}

#[tauri::command]
async fn privacy_camera() -> Result<nguba_privacy::capability::Report, String> {
    background(nguba_privacy::capability::report).await
}

/// Programmes en cours d'exécution sans signature valide.
#[tauri::command]
async fn privacy_unsigned() -> Result<nguba_privacy::signature::Report, String> {
    background(|| {
        use nguba_privacy::signature;
        signature::report(signature::check_many(nguba_engine::targets::running_images()))
    })
    .await
}

#[tauri::command]
async fn firewall_status() -> Result<nguba_privacy::firewall::Status, String> {
    background(nguba_privacy::firewall::status).await
}

/// `action` : block ou unblock (administrateur).
#[tauri::command]
async fn firewall_set(program: String, block: bool) -> Result<String, String> {
    if !std::path::Path::new(&program).is_absolute() {
        return Err("chemin de programme invalide".into());
    }
    run_admin("nguba.exe", vec!["firewall".into(), if block { "block" } else { "unblock" }.into(), admin_arg(&program)?]).await
}

/// Fiche d'un programme cité dans une alerte. `cmdline` : commande de l'alerte,
/// pour viser la bibliothèque et non rundll32. `admin` : relit tout avec les
/// droits administrateur (programmes et tâches des autres comptes).
#[tauri::command]
async fn program_details(state: State<'_, AppState>, path: String, cmdline: String, admin: bool) -> Result<serde_json::Value, String> {
    let subject = nguba_monitor::program::subject(&path, &cmdline);
    if admin {
        let out = run_admin("nguba.exe", vec!["program".into(), "details".into(), admin_arg(&subject)?, "--json".into()]).await?;
        let mut d: serde_json::Value = serde_json::from_str(&out).map_err(|_| "réponse illisible".to_string())?;
        d["admin"] = true.into();
        return Ok(with_network(d));
    }
    let engine = state.engine();
    background(move || {
        let d = nguba_monitor::program::inspect(&subject, &data_dir(), |b| engine.as_ref().and_then(|e| e.scan_bytes(b).ok()).unwrap_or_default());
        serde_json::to_value(d).map(with_network).map_err(|e| e.to_string())
    })
    .await?
}

/// Complète la fiche avec les connexions de ses processus et le pare-feu.
fn with_network(mut d: serde_json::Value) -> serde_json::Value {
    let pids: Vec<u64> = d["processes"].as_array().map(|l| l.iter().filter_map(|p| p["pid"].as_u64()).collect()).unwrap_or_default();
    let conns: Vec<_> = if pids.is_empty() { vec![] } else { nguba_net::connections::list().into_iter().filter(|c| pids.contains(&(c.pid as u64))).collect() };
    let mut listens: Vec<u16> = conns.iter().filter(|c| c.state == "listen").map(|c| c.local_port).collect();
    listens.sort_unstable();
    listens.dedup();
    let mut remotes: Vec<String> = conns.iter().filter(|c| c.remote_public).filter_map(|c| Some(format!("{}:{}", c.remote_ip?, c.remote_port?))).collect();
    remotes.sort();
    remotes.dedup();
    let path = d["path"].as_str().unwrap_or_default().to_string();
    d["listens"] = listens.into();
    d["remotes"] = remotes.into();
    d["blocked"] = nguba_privacy::firewall::status().blocked.iter().any(|b| b.program.eq_ignore_ascii_case(&path)).into();
    d
}

/// `action` : stop, quarantine ou allow (`sha256` : contenu examiné par l'utilisateur).
#[tauri::command]
async fn program_action(path: String, action: String, sha256: Option<String>) -> Result<String, String> {
    let p = admin_arg(&path)?;
    let args = match (action.as_str(), sha256) {
        ("stop", _) => vec!["program".into(), "stop".into(), p],
        ("quarantine", _) => {
            // Les démarrages de cet utilisateur se règlent sous son compte, qui
            // peut différer de celui de l'administrateur.
            background(move || {
                for e in nguba_privacy::autoruns::list() {
                    if e.enabled && e.can_toggle && !e.needs_admin && e.image.as_deref().is_some_and(|i| i.eq_ignore_ascii_case(&path)) {
                        let _ = nguba_privacy::autoruns::set_enabled(&e.id, false);
                    }
                }
            })
            .await?;
            vec!["program".into(), "quarantine".into(), p]
        }
        ("allow", Some(h)) if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) => vec!["quarantine".into(), "allow".into(), p, "--sha256".into(), h],
        _ => return Err("Action invalide.".into()),
    };
    run_admin("nguba.exe", args).await
}

fn main() {
    nguba_engine::trustenv::apply();
    // Reprise des réglages de l'ancienne version (CUBIC DEFENDER, jusqu'à la 0.16).
    nguba_engine::legacy::migrate_user_data();
    let state = AppState {
        engine: Default::default(),
        engine_error: Default::default(),
        cancel: Arc::new(AtomicBool::new(false)),
        paused: Arc::new(AtomicBool::new(false)),
        net_cancel: Arc::new(AtomicBool::new(false)),
        osint: Default::default(),
    };
    // Bases OSINT (géolocalisation, opérateurs, listes) chargées en arrière-plan.
    {
        let slot = state.osint.clone();
        std::thread::spawn(move || {
            lower_thread_priority();
            let o = Arc::new(nguba_osint::Osint::load(&nguba_osint::default_dir()));
            slot.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(o);
        });
    }
    // Compilation des règles en arrière-plan, à priorité réduite.
    {
        let (slot, err) = (state.engine.clone(), state.engine_error.clone());
        std::thread::spawn(move || match load_engine() {
            Ok(e) => *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(e)),
            Err(e) => *err.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.to_string()),
        });
    }
    let intel_osint = state.osint.clone();
    let assistant_engine = state.engine.clone();
    let start_hidden = std::env::args().any(|a| a == "--background");
    if std::env::args().any(|a| a == "--after-update") {
        // Laisse l'ancienne version se fermer (une seule interface à la fois).
        std::thread::sleep(Duration::from_secs(3));
        // Nettoyage du téléchargement et des programmes remplacés.
        let _ = fs::remove_dir_all(app_update_dir());
        if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) {
            for n in nguba_update::app::ALLOWED {
                let _ = fs::remove_file(dir.join(format!("{n}.old")));
            }
        }
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(move |app| {
            use tauri::Manager;
            let settings = background::UiSettings::load(&background::settings_path());
            background::register_notifications(&app.config().identifier);
            background::remove_legacy_autostart();
            background::set_autostart(settings.autostart);
            if let Err(e) = build_tray(app) {
                eprintln!("icône de notification impossible : {e}");
            }
            if start_hidden {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }
            start_notifier(app.handle().clone());
            intel::start(app.handle().clone(), intel_osint.clone());
            shield::start(app.handle().clone());
            activity::start(app.handle().clone());
            assistant::init(app.handle().clone(), assistant_engine.clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                // Fermer la fenêtre la cache : la surveillance et les notifications continuent.
                if background::UiSettings::load(&background::settings_path()).background {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            get_status,
            recent_events,
            system_events,
            signature_bases,
            open_bases_folder,
            set_community_rules,
            explain_old_stop,
            scan_targets,
            scan_settings,
            save_scan_settings,
            scan_history,
            scan,
            cancel_scan,
            pause_scan,
            list_quarantine,
            quarantine_action,
            list_allowed,
            set_protection,
            update_rules,
            net_overview,
            net_scope_add,
            net_scope_add_local,
            net_scope_remove,
            net_discover,
            net_scan,
            net_cancel,
            net_profiles,
            net_history,
            net_history_get,
            net_report,
            net_traceroute,
            net_devices,
            net_device_set,
            net_connections,
            net_capture,
            net_capture_stop,
            net_capture_live,
            net_capture_available,
            net_audit,
            osint_status,
            osint_update,
            osint_map,
            osint_set_home,
            osint_lookup,
            osint_vulns,
            open_cve_page,
            open_about_link,
            osint_open_custom,
            intel::intel_overview,
            offline::offline_overview,
            offline::offline_defender_start,
            offline::offline_key_disks,
            offline::offline_key_release,
            offline::offline_key_write,
            offline::offline_key_progress,
            offline::offline_key_reboot,
            shield::shield_overview,
            shield::ai_apps,
            shield::shield_save,
            shield::shield_forget,
            shield::ai_check_path,
            shield::ai_check_text,
            shield::behavior_report,
            shield::journal_report,
            intel::intel_set,
            intel::intel_reset,
            intel::intel_plan,
            intel::intel_apply,
            intel::intel_active,
            privacy_usage,
            privacy_save_settings,
            privacy_startup,
            privacy_startup_set,
            privacy_camera,
            privacy_unsigned,
            firewall_status,
            firewall_set,
            ui_settings,
            ui_settings_save,
            notify_test,
            activity::activity_overview,
            activity::activity_preview,
            activity::activity_set,
            activity::activity_send,
            app_update_check,
            app_update_install,
            advanced_overview,
            advanced_save,
            vault_list,
            vault_restore,
            risk_analyze,
            program_details,
            program_action,
            exploit_check,
            assistant::assistant_overview,
            assistant::assistant_save,
            assistant::assistant_download,
            assistant::assistant_ask,
            assistant::assistant_resolve,
            assistant::assistant_wake,
            assistant::assistant_speaking,
            assistant::assistant_enroll_start,
            assistant::assistant_enroll_cancel,
            assistant::assistant_enroll_finish
        ])
        .run(tauri::generate_context!())
        .expect("impossible de lancer l'interface");
}

// ---------------------------------------------------------------------------
// Protection avancée : garde anti-exploit, score de risque, coffre anti-rançongiciel.
// ---------------------------------------------------------------------------

/// Réglages, état du coffre et derniers événements de la protection avancée.
#[tauri::command]
async fn advanced_overview() -> Result<serde_json::Value, String> {
    background(|| {
        let cfg = Config::load_or_default(&data_dir().join("config.json"));
        let (hist, _) = nguba_monitor::vault::read_index(&nguba_monitor::vault::index_path(&data_dir()));
        let mut shas = std::collections::HashMap::new();
        let mut by_ext: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        for h in &hist {
            for v in &h.versions {
                shas.insert(v.sha256.clone(), v.size);
            }
            let ext = h.path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
            *by_ext.entry(ext).or_default() += 1;
        }
        let mut exts: Vec<(String, u64)> = by_ext.into_iter().collect();
        exts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        exts.truncate(6);
        let versions: usize = hist.iter().map(|h| h.versions.len()).sum();
        let last = hist.iter().flat_map(|h| h.versions.iter().map(|v| v.saved)).max();
        let events = read_events(&["exploit_behavior", "risky_file", "files_restored", "behavior", "vault_ready", "script_threat"], 200);
        serde_json::json!({
            "service": elevate::service_state(),
            "behavior": cfg.behavior,
            "canaries": cfg.canaries,
            "kill_ransomware": cfg.kill_ransomware,
            "settings": cfg.advanced,
            "folders": cfg.advanced.vault.effective_folders(),
            "vault": {
                "files": hist.len(),
                "versions": versions,
                "bytes": shas.values().sum::<u64>(),
                "max_bytes": cfg.advanced.vault.max_total_mb * 1024 * 1024,
                "last_backup": last,
                "by_ext": exts,
            },
            "events": events,
            "now": nguba_privacy::now_secs(),
        })
    })
    .await
}

/// Enregistre les réglages de la protection avancée (administrateur).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn advanced_save(
    exploit_guard: bool,
    exploit_block: String,
    risk: bool,
    risk_alert: u32,
    risk_quarantine: u32,
    vault: bool,
    vault_gb: u64,
    auto_restore: bool,
) -> Result<String, String> {
    if !["off", "critique", "haute"].contains(&exploit_block.as_str()) || !(1..=100).contains(&risk_alert) || risk_quarantine > 100 || !(1..=1000).contains(&vault_gb) {
        return Err("réglage invalide".into());
    }
    let onoff = |b: bool| if b { "on" } else { "off" }.to_string();
    run_admin(
        "nguba-service.exe",
        vec![
            "configure".into(),
            "--exploit-guard".into(),
            onoff(exploit_guard),
            "--exploit-block".into(),
            exploit_block,
            "--risk".into(),
            onoff(risk),
            "--risk-alert".into(),
            risk_alert.to_string(),
            "--risk-quarantine".into(),
            risk_quarantine.to_string(),
            "--vault".into(),
            onoff(vault),
            "--vault-gb".into(),
            vault_gb.to_string(),
            "--auto-restore".into(),
            onoff(auto_restore),
        ],
    )
    .await
}

/// Fichiers du coffre (les plus récemment sauvegardés d'abord).
#[tauri::command]
async fn vault_list(filter: String, limit: usize) -> Result<Vec<nguba_monitor::vault::FileHistory>, String> {
    background(move || {
        let (mut hist, _) = nguba_monitor::vault::read_index(&nguba_monitor::vault::index_path(&data_dir()));
        let f = filter.to_lowercase();
        if !f.is_empty() {
            hist.retain(|h| h.path.to_string_lossy().to_lowercase().contains(&f));
        }
        hist.sort_by_key(|h| std::cmp::Reverse(h.versions.last().map(|v| v.saved).unwrap_or(0)));
        hist.truncate(limit.clamp(1, 500));
        hist
    })
    .await
}

/// Restaure une version d'un fichier (administrateur : le coffre est protégé).
#[tauri::command]
async fn vault_restore(path: String, sha256: String, to: Option<String>) -> Result<String, String> {
    let mut args = vec!["protect".into(), "vault-restore".into(), admin_arg(&path)?, "--sha256".into(), admin_arg(&sha256)?];
    if let Some(t) = to.filter(|t| !t.is_empty()) {
        args.push("--to".into());
        args.push(admin_arg(&t)?);
    }
    run_admin("nguba.exe", args).await
}

/// Score de risque d'un exécutable choisi par l'utilisateur.
#[tauri::command]
async fn risk_analyze(path: String) -> Result<Option<nguba_engine::risk::RiskReport>, String> {
    background(move || nguba_engine::risk::assess_file(std::path::Path::new(&path))).await
}

/// Teste les règles anti-exploit sur un lancement décrit par l'utilisateur.
#[tauri::command]
async fn exploit_check(image: String, parent: String, cmdline: String) -> Result<Vec<nguba_behavior::exploit::Finding>, String> {
    background(move || {
        nguba_behavior::exploit::evaluate_all(&nguba_behavior::exploit::ProcStart { pid: 0, image, cmdline, parent_pid: 0, parent_image: parent })
    })
    .await
}

#[cfg(test)]
mod quarantine_tests {
    use super::*;
    use nguba_engine::quarantine::LockedEntry;

    /// Une fiche illisible reste affichée, complétée par le journal du service.
    #[test]
    fn locked_entries_are_completed_from_the_journal() {
        let c = Contents {
            entries: vec![],
            locked: vec![LockedEntry { id: "a-1".into(), quarantined_at: 10 }, LockedEntry { id: "b-2".into(), quarantined_at: 20 }],
        };
        let events = [serde_json::json!({"event": "threat", "path": r"C:\x\e.com", "detections": [{"rule": "EICAR"}], "quarantine_id": "a-1"})];
        let rows = quarantine_rows(c, &events);
        assert_eq!(rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["b-2", "a-1"], "plus récent d'abord");
        assert_eq!(rows[1].original_path, r"C:\x\e.com");
        assert_eq!(rows[1].rules, ["EICAR"]);
        assert!(rows[0].original_path.is_empty() && rows[0].locked);
    }
}
