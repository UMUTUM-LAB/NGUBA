//! Protection « temps réel » sans pilote noyau.
//!
//! On demande à Windows de nous prévenir quand un fichier est créé ou modifié
//! dans les dossiers surveillés (API `ReadDirectoryChangesW`, via la crate
//! `notify`). On attend que le fichier ne bouge plus pendant un court délai
//! (le temps qu'un téléchargement se termine), puis on l'analyse et on le met
//! en quarantaine s'il est malveillant.
//!
//! Limite connue (corrigée en V1 par le pilote minifilter) : l'analyse a lieu
//! *après* l'écriture, donc un fichier lancé dans la milliseconde qui suit
//! peut s'exécuter avant d'être bloqué.

pub mod program;
pub mod config;
pub mod vault;
pub mod winevents;

pub use nguba_privacy;

use nguba_engine::quarantine::Quarantine;
use nguba_engine::{online, Detection, Engine, ScanEvent};
use nguba_behavior::{Analyzer, FileActivity, FileOp, Verdict};
use notify::event::{ModifyKind, RenameMode};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Ce que le moniteur signale à l'extérieur (journal, future interface...).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum MonitorEvent {
    Started { paths: Vec<PathBuf>, rules: usize },
    WatchFailed { path: PathBuf, error: String },
    Threat {
        time: u64,
        path: PathBuf,
        sha256: String,
        detections: Vec<Detection>,
        quarantine_id: Option<String>,
        quarantine_error: Option<String>,
        /// Laissé en place exprès : outil à vérifier ou fausse alerte probable.
        #[serde(skip_serializing_if = "Option::is_none")]
        held: Option<HeldKind>,
    },
    ScanError { path: PathBuf, error: String },
    /// Comportement suspect (rançongiciel probable).
    Behavior {
        time: u64,
        #[serde(flatten)]
        verdict: Verdict,
        /// Mesures prises (processus arrêté, exécutable en quarantaine...).
        actions: Vec<String>,
    },
    RulesUpdated { time: u64, from: u64, to: u64 },
    /// Base communautaire mise à jour (YARA Forge...).
    SourcesUpdated { time: u64, source: String, tag: String, kept: usize, total: usize },
    /// Début d'une analyse automatique (`kind` : quick, full, usb).
    ScanStarted { time: u64, kind: String, reason: String, targets: Vec<PathBuf> },
    /// Fin d'une analyse automatique.
    ScanFinished {
        time: u64,
        kind: String,
        reason: String,
        scanned: u64,
        threats: u64,
        errors: u64,
        seconds: f64,
        cancelled: bool,
        /// Gros fichiers dont seuls le début et la fin ont été lus (vidéos...).
        quick_checks: u64,
        /// Fichiers trop longs pour être lus jusqu'au bout.
        partial_reads: u64,
    },
    UpdateFailed { time: u64, error: String },
    /// Un programme accède à Internet pour la première fois.
    NewProgramOnline { time: u64, exe: String, name: String, remote: String },
    /// Un programme envoie beaucoup plus qu'il ne reçoit : fuite de données probable.
    ExfiltrationSuspected {
        time: u64,
        exe: String,
        name: String,
        sent: u64,
        received: u64,
        window_secs: u64,
        /// `high` ou `info` (logiciel de synchronisation connu).
        severity: String,
        remotes: Vec<String>,
    },
    /// Autoprotection : `recovered` (le service a été arrêté anormalement puis
    /// relancé par Windows) ou `harden_failed` (protection partielle).
    /// Depuis la 0.18, après un arrêt non signalé, `kind` dit ce qui s'est passé
    /// d'après le journal de Windows : `pc_restart`, `pc_unexpected`,
    /// `service_crashed` ou `service_killed` (voir [`winevents::diagnose`]).
    SelfProtection {
        time: u64,
        kind: String,
        detail: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        /// info, attention, grave
        #[serde(skip_serializing_if = "Option::is_none")]
        severity: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cause: Option<winevents::SysEvent>,
    },
    /// Garde anti-exploit : lancement de programme suspect.
    ExploitBehavior {
        time: u64,
        pid: u32,
        image: String,
        cmdline: String,
        parent_pid: u32,
        parent_image: String,
        #[serde(flatten)]
        finding: nguba_behavior::exploit::Finding,
        actions: Vec<String>,
    },
    /// Script suspect transmis par Windows à l'AMSI (PowerShell, macro, VBScript...).
    ScriptThreat {
        time: u64,
        pid: u32,
        /// Application qui exécute le script (PowerShell, Word...).
        app: String,
        /// Programme du processus (chemin complet si connu).
        image: String,
        /// Nom du contenu (fichier du script, s'il y en a un).
        content_name: String,
        score: u32,
        reasons: Vec<String>,
        /// Règles YARA reconnues dans le script.
        rules: Vec<String>,
        excerpt: String,
        actions: Vec<String>,
    },
    /// Nouvel exécutable inconnu au score de risque élevé.
    RiskyFile {
        time: u64,
        path: PathBuf,
        sha256: String,
        score: u32,
        level: String,
        reasons: Vec<String>,
        signed: bool,
        /// « À vérifier » : signalé sur l'avis du modèle, score sous le seuil.
        #[serde(default)]
        review: bool,
        quarantine_id: Option<String>,
    },
    /// Fichiers remis en état après l'arrêt d'un rançongiciel.
    FilesRestored {
        time: u64,
        image: Option<PathBuf>,
        restored: usize,
        failed: usize,
        set_aside: usize,
        samples: Vec<PathBuf>,
        errors: Vec<String>,
    },
    /// Première sauvegarde complète des dossiers protégés terminée.
    VaultReady { time: u64, files: usize, versions: usize, bytes: u64, seconds: f64 },
    /// Un fichier piège a été ouvert (agent d'attaque, voleur d'identifiants).
    DecoyTouched {
        time: u64,
        pid: u32,
        image: String,
        path: PathBuf,
        kind: String,
        title: String,
        explanation: String,
        /// critique (programme inconnu) ou haute
        severity: String,
        signed: Option<bool>,
        actions: Vec<String>,
    },
    /// Fichiers pièges mis en place.
    DecoysReady { time: u64, created: Vec<PathBuf>, total: usize },
    /// Essais de mots de passe en rafale (journal de sécurité de Windows).
    LogonAttack {
        time: u64,
        #[serde(flatten)]
        finding: nguba_behavior::logons::LogonFinding,
        actions: Vec<String>,
    },
    /// Changement de niveau de la posture adaptative.
    PostureChanged {
        time: u64,
        from: nguba_behavior::posture::Level,
        to: nguba_behavior::posture::Level,
        cause: String,
        /// Réactions automatiques désormais en vigueur (texte).
        measures: Vec<String>,
    },
    /// Indicateur retenu par l'apprentissage automatique (programme, adresse).
    Learned { time: u64, kind: String, value: String, reason: String },
    Stopped,
}

/// Renvoie le processus qui a écrit récemment ce fichier : (pid, exécutable).
pub type Attributor = Arc<dyn Fn(&Path) -> Option<(u32, Option<PathBuf>)> + Send + Sync>;
/// Réagit à un verdict (arrêt du processus...) et décrit les mesures prises.
pub type Responder = Arc<dyn Fn(&Verdict) -> Vec<String> + Send + Sync>;

/// Nom des fichiers-pièges déposés dans chaque dossier surveillé.
pub const CANARY_NAMES: &[&str] = &["!nguba-canary.docx", "~nguba-canary.pdf"];

/// Les événements ETW arrivent par paquets environ chaque seconde : avec une
/// attribution, on attend ce délai avant d'analyser une opération.
pub const ATTRIBUTION_DELAY: Duration = Duration::from_millis(1500);

pub struct MonitorOptions {
    /// Dossiers à surveiller (récursivement).
    pub paths: Vec<PathBuf>,
    /// Délai sans modification avant d'analyser un fichier.
    pub settle: Duration,
    /// Coffre de quarantaine ; `None` = on signale seulement.
    pub quarantine: Option<Quarantine>,
    /// Active l'analyse comportementale (anti-rançongiciel).
    pub behavior: bool,
    /// Dépose des fichiers-pièges dans les dossiers surveillés.
    pub canaries: bool,
    pub attributor: Option<Attributor>,
    pub responder: Option<Responder>,
    /// Coffre de sauvegarde des documents (protection avancée).
    pub vault: Option<Arc<Mutex<vault::Vault>>>,
    /// Score de risque des nouveaux exécutables : (seuil d'alerte, seuil de quarantaine, 0 = jamais).
    pub risk: Option<(u32, u32)>,
}

impl MonitorOptions {
    pub fn new(paths: Vec<PathBuf>, settle: Duration, quarantine: Option<Quarantine>) -> Self {
        Self { paths, settle, quarantine, behavior: true, canaries: false, attributor: None, responder: None, vault: None, risk: None }
    }
}

/// Contenu d'un fichier-piège : en-tête plausible, mais sans valeur.
fn canary_data(name: &str) -> Vec<u8> {
    let mut data: Vec<u8> = if name.ends_with(".pdf") { b"%PDF-1.4\n".to_vec() } else { b"PK\x03\x04".to_vec() };
    data.extend(std::iter::repeat_n(b"NGUBA - fichier de protection, ne pas modifier. ".as_slice(), 64).flatten());
    data
}

/// Le fichier-piège a-t-il encore son contenu d'origine ? Windows signale aussi
/// comme « modification » un simple changement d'attribut, fait par les
/// logiciels de sauvegarde ou de synchronisation.
fn canary_intact(p: &Path) -> bool {
    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| std::fs::read(p).is_ok_and(|d| d == canary_data(n)))
}

/// Pourquoi un fichier détecté est laissé en place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldKind {
    /// Outil douteux : à l'utilisateur de décider.
    Review,
    /// Signature valide, accusé seulement par des règles imprécises.
    LikelyFalse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub kind: HeldKind,
    pub text: String,
}

/// Isole un fichier détecté (ou le laisse en place, voir [`hold_back`]) et
/// renvoie l'alerte à publier.
fn isolate(r: nguba_engine::FileReport, vault: Option<&Quarantine>) -> MonitorEvent {
    let held = hold_back(&r.path, &r.detections);
    let (quarantine_id, quarantine_error) = match vault {
        Some(_) if held.is_some() => (None, held.as_ref().map(|h| h.text.clone())),
        Some(v) => match v.add(&r.path, &r.detections) {
            Ok(e) => (Some(e.id), None),
            Err(e) => (None, Some(e.to_string())),
        },
        None => (None, None),
    };
    MonitorEvent::Threat {
        time: now_secs(),
        path: r.path,
        sha256: r.sha256,
        detections: r.detections,
        quarantine_id,
        quarantine_error,
        held: held.map(|h| h.kind),
    }
}

/// Une image de disque de machine virtuelle ou une base de données change sans
/// arrêt : la surveillance ne la relit pas plus d'une fois par jour. Ce qui en
/// sort est analysé en arrivant sur le disque, et les programmes sont toujours relus.
const REREAD: Duration = Duration::from_secs(24 * 3600);

/// Raison de ne PAS mettre en quarantaine d'office un fichier détecté : il porte
/// la signature valide d'un éditeur et n'est accusé que par des règles
/// communautaires, dont NGUBA ne garantit pas la qualité, ou par une règle
/// d'outil (un antivirus cite le nom des activateurs pirates). Il reste signalé.
/// Un outil douteux non signé (activateur pirate) reste aussi en place : à
/// l'utilisateur de décider.
pub fn hold_back(path: &Path, detections: &[Detection]) -> Option<Held> {
    hold_back_signed(&nguba_privacy::signature::check_cached, path, detections)
}

fn hold_back_signed(sign: &dyn Fn(&Path) -> nguba_privacy::signature::Signature, path: &Path, detections: &[Detection]) -> Option<Held> {
    // Une archive ou une image de disque de plusieurs centaines de Mo contient
    // aussi les fichiers de l'utilisateur : à lui de décider.
    if !detections.is_empty() && std::fs::metadata(path).is_ok_and(|m| m.len() > nguba_engine::DEFAULT_MAX_FILE_SIZE) && nguba_engine::big::holds_other_files(path) {
        return Some(Held {
            kind: HeldKind::Review,
            text: "à vérifier : gros fichier laissé en place, car il peut aussi contenir vos données. N'ouvrez pas ce qu'il contient ; « Que faire ? » permet de le mettre en quarantaine".into(),
        });
    }
    // Une seule règle précise de NGUBA suffit pour une quarantaine normale.
    if detections.is_empty() || !detections.iter().all(|d| d.is_community() || d.is_tool()) {
        return None;
    }
    let s = sign(path);
    if s.is_trusted() {
        let text = format!("laissé en place : signature valide ({}), fausse alerte probable", s.publisher().unwrap_or("éditeur vérifié"));
        return Some(Held { kind: HeldKind::LikelyFalse, text });
    }
    detections.iter().all(Detection::is_tool).then(|| Held {
        kind: HeldKind::Review,
        text: "à vérifier : laissé en place, car ce n'est pas forcément un virus. « Que faire ? » permet de le mettre en quarantaine".into(),
    })
}

/// Score de risque d'un programme ou d'une bibliothèque, s'il mérite une alerte :
/// score d'au moins `alert`, ou modèle d'apprentissage très sûr de lui alors que
/// Windows ne reconnaît aucune signature (« à vérifier »).
pub fn assess_risky(path: &Path, alert: u32) -> Option<nguba_engine::risk::RiskReport> {
    let mut r = nguba_engine::risk::assess_file(path)?;
    // Contrôle de signature seulement si besoin : il est lent.
    if r.review || r.padding > 0 {
        let trusted = nguba_privacy::signature::check_cached(path).is_trusted();
        // La signature d'un fichier gonflé n'entre pas dans son score : Windows tranche.
        if trusted && r.padding > 0 {
            return None;
        }
        r.review &= !trusted;
    }
    (r.score >= alert || r.review).then_some(r)
}

/// Événement correspondant à un fichier jugé risqué.
pub fn risky_event(path: PathBuf, r: &nguba_engine::risk::RiskReport, alert: u32, quarantine_id: Option<String>) -> MonitorEvent {
    MonitorEvent::RiskyFile {
        time: now_secs(),
        path,
        sha256: r.sha256.clone(),
        score: r.score,
        level: r.level.to_string(),
        reasons: r.reasons.iter().filter(|x| x.points > 0).map(|x| x.text.clone()).collect(),
        signed: r.signed,
        review: r.review && r.score < alert,
        quarantine_id,
    }
}

/// Crée (si besoin) les fichiers-pièges d'un dossier et renvoie leurs chemins.
pub fn ensure_canaries(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for name in CANARY_NAMES {
        let p = dir.join(name);
        // Abîmé par une ancienne attaque : remis en état, sinon le moindre
        // changement d'attribut (sauvegarde...) passerait pour un chiffrement.
        if std::fs::read(&p).is_ok_and(|d| d != canary_data(name)) {
            let _ = nguba_engine::safefs::remove_verified(&p);
        }
        if !p.exists() && write_hidden(&p, &canary_data(name)).is_err() {
            continue;
        }
        out.push(norm(&p));
    }
    out
}

#[cfg(windows)]
fn write_hidden(p: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    // Le service est SYSTEM et le dossier appartient à l'utilisateur : un lien
    // glissé dans le chemin ferait écrire le piège ailleurs (voir safefs).
    nguba_engine::safefs::check_no_links(p)?;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).attributes(FILE_ATTRIBUTE_HIDDEN).open(p)?;
    nguba_engine::safefs::verify_handle(&f, p)?;
    f.write_all(data)
}

#[cfg(not(windows))]
fn write_hidden(p: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(p, data)
}

/// Retire le préfixe `\\?\` que `canonicalize` ajoute sous Windows.
pub fn strip_verbatim(p: PathBuf) -> PathBuf {
    match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => p,
    }
}

/// Chemin absolu normalisé (même si le fichier n'existe plus).
pub fn norm(p: &Path) -> PathBuf {
    strip_verbatim(std::fs::canonicalize(p).unwrap_or_else(|_| {
        // Fichier supprimé ou renommé : on normalise le dossier parent.
        match (p.parent().and_then(|d| std::fs::canonicalize(d).ok()), p.file_name()) {
            (Some(d), Some(n)) => d.join(n),
            _ => p.to_path_buf(),
        }
    }))
}

/// Identité d'un fichier : un programme peut remettre la taille et la date d'un
/// fichier qu'il a remplacé, pas son identité complète (voir `nguba_engine::cache`).
type Stamp = Option<nguba_engine::cache::Identity>;
type Risky = Option<nguba_engine::risk::RiskReport>;

/// Fichier à lire par un fil d'analyse.
struct Job {
    path: PathBuf,
    stamp: Stamp,
    tries: u32,
    big: bool,
}

/// Résultat rendu à la surveillance (`None` : menace, déjà traitée).
struct Done {
    job: Job,
    event: Option<ScanEvent>,
    risky: Risky,
}

/// Fichiers ordinaires confiés d'avance au fil d'analyse. Les autres attendent
/// dans `pending`, où un programme passe devant un document.
const QUEUE: usize = 8;
/// Fichiers retrouvés dans un dossier : au plus par parcours, et en attente d'analyse.
const WALK_MAX: usize = 200_000;
const PENDING_MAX: usize = 20_000;
/// Délai entre deux parcours complets quand Windows perd des événements.
const WALK_PAUSE: Duration = Duration::from_secs(30);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Le fichier est-il arrivé ou a-t-il changé depuis `since` ?
fn changed_since(path: &Path, meta: &std::fs::Metadata, since: SystemTime) -> bool {
    if meta.modified().is_ok_and(|t| t >= since) || meta.created().is_ok_and(|t| t >= since) {
        return true;
    }
    // Ces deux dates se falsifient ; la troisième coûte une ouverture, gardée pour les programmes.
    let secs = since.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let limit = if cfg!(windows) { (secs as i64 + 11_644_473_600) * 10_000_000 } else { secs as i64 * 1_000_000_000 };
    is_exe_name(path) && nguba_engine::cache::identity(path).is_some_and(|i| i.changed >= limit)
}

/// Parcourt des dossiers (jamais à travers un lien) et envoie leurs fichiers.
fn walk(dirs: Vec<PathBuf>, since: Option<SystemTime>, stop: &AtomicBool, out: &mpsc::SyncSender<PathBuf>) {
    let mut stack = dirs;
    let mut sent = 0;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            if stop.load(Ordering::Relaxed) || sent >= WALK_MAX {
                return;
            }
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                let p = e.path();
                if since.is_some_and(|t| !e.metadata().is_ok_and(|m| changed_since(&p, &m, t))) {
                    continue;
                }
                sent += 1;
                if out.send(p).is_err() {
                    return;
                }
            }
        }
    }
}

/// Moniteur en cours d'exécution. `stop()` (ou la destruction) l'arrête proprement.
pub struct Monitor {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Monitor {
    pub fn start(
        engine: Arc<Engine>,
        options: MonitorOptions,
        on_event: impl Fn(MonitorEvent) + Send + 'static,
    ) -> Result<Self, notify::Error> {
        let (tx, rx) = mpsc::channel::<notify::Result<notify::Event>>();
        let mut watcher: RecommendedWatcher = notify::recommended_watcher(tx)?;

        // Les fichiers de la quarantaine ne doivent jamais être ré-analysés.
        let ignored: Option<PathBuf> = options
            .quarantine
            .as_ref()
            .map(|q| std::fs::canonicalize(q.dir()).unwrap_or_else(|_| q.dir().to_path_buf()));

        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let mut analyzer = Analyzer::new();
        if options.behavior && options.canaries {
            for p in &options.paths {
                if p.is_dir() && !nguba_engine::places::is_synced(p) {
                    for c in ensure_canaries(p) {
                        analyzer.add_canary(c);
                    }
                }
            }
        }
        let behavior = options.behavior;
        let attributor = options.attributor.clone();
        let responder = options.responder.clone();
        let own_pid = std::process::id();

        let mut watched = Vec::new();
        for p in &options.paths {
            match watcher.watch(p, RecursiveMode::Recursive) {
                Ok(()) => watched.push(p.clone()),
                Err(e) => on_event(MonitorEvent::WatchFailed { path: p.clone(), error: e.to_string() }),
            }
        }
        on_event(MonitorEvent::Started { paths: watched.clone(), rules: engine.rule_count() });

        let settle = options.settle;
        let vault = options.quarantine.map(Arc::new);
        let docs = options.vault.clone();
        let doc_folders: Vec<PathBuf> = docs
            .as_ref()
            .map(|v| lock(v).cfg.effective_folders().iter().map(|p| norm(p)).collect())
            .unwrap_or_default();
        let auto_restore = docs.as_ref().is_some_and(|v| lock(v).cfg.auto_restore);
        let risk = options.risk;
        // Messages des threads auxiliaires (première sauvegarde du coffre).
        let (side_tx, side_rx) = mpsc::channel::<MonitorEvent>();
        if let Some(v) = docs.clone() {
            let (folders, stop3, side_tx) = (doc_folders.clone(), stop.clone(), side_tx.clone());
            let _ = std::thread::Builder::new().name("nguba-vault".into()).spawn(move || {
                let t0 = Instant::now();
                baseline(&v, &folders, &stop3);
                if !stop3.load(Ordering::Relaxed) {
                    let st = lock(&v).stats();
                    let _ = side_tx.send(MonitorEvent::VaultReady {
                        time: now_secs(),
                        files: st.files,
                        versions: st.versions,
                        bytes: st.bytes,
                        seconds: t0.elapsed().as_secs_f64(),
                    });
                }
            });
        }

        // Lire un fichier peut durer (fichier énorme, ou piégé pour occuper une
        // règle 20 secondes) : d'autres fils s'en chargent, pour que la
        // surveillance des comportements (rançongiciel) ne s'arrête jamais.
        let (small_tx, small_rx) = mpsc::channel::<Job>();
        let (big_tx, big_rx) = mpsc::channel::<Job>();
        let (done_tx, done_rx) = mpsc::channel::<Done>();
        let mut scanners = Vec::new();
        for (name, jobs) in [("nguba-scan", small_rx), ("nguba-gros", big_rx)] {
            let (engine, stop, vault, alerts, done_tx) = (engine.clone(), stop.clone(), vault.clone(), side_tx.clone(), done_tx.clone());
            let (docs, doc_folders) = (docs.clone(), doc_folders.clone());
            scanners.push(std::thread::Builder::new().name(name.into()).spawn(move || {
                for job in jobs {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let event = engine.scan_file_cancellable(&job.path, &stop);
                    let (event, risky) = match event {
                        ScanEvent::Scanned(r) if r.is_infected() => {
                            let _ = alerts.send(isolate(r, vault.as_deref()));
                            (None, None)
                        }
                        ScanEvent::Scanned(r) => {
                            // Coffre : nouvelle version saine d'un document protégé.
                            if let Some(v) = &docs {
                                let mut v = lock(v);
                                if v.should_protect(&r.path, &doc_folders) {
                                    let _ = v.backup(&r.path);
                                }
                            }
                            let risky = risk.filter(|_| is_exe_name(&r.path)).and_then(|(alert, _)| assess_risky(&r.path, alert));
                            (Some(ScanEvent::Scanned(r)), risky)
                        }
                        ev => (Some(ev), None),
                    };
                    if done_tx.send(Done { job, event, risky }).is_err() {
                        return;
                    }
                }
            })?);
        }
        drop(done_tx);

        // Fichiers que Windows n'a pas signalés un par un : dossier déplacé d'un
        // coup dans un dossier surveillé, ou événements perdus dans une rafale.
        let (walk_tx, walk_rx) = mpsc::channel::<(Vec<PathBuf>, Option<SystemTime>)>();
        let (found_tx, found_rx) = mpsc::sync_channel::<PathBuf>(1000);
        {
            let stop = stop.clone();
            std::thread::Builder::new().name("nguba-walk".into()).spawn(move || {
                for (dirs, since) in walk_rx {
                    walk(dirs, since, &stop, &found_tx);
                }
            })?;
        }

        let worker = std::thread::Builder::new()
            .name("nguba-monitor".into())
            .spawn(move || {
                let _watcher = watcher; // garde le watcher vivant dans ce thread
                // chemin -> (dernier changement vu, nombre d'essais ratés)
                let mut pending: HashMap<PathBuf, (Instant, u32)> = HashMap::new();
                let mut rename_from: Option<PathBuf> = None;
                let mut deferred: std::collections::VecDeque<(Instant, FileOp, PathBuf, Option<nguba_behavior::Probe>)> = Default::default();
                let delay = if attributor.is_some() { ATTRIBUTION_DELAY } else { Duration::ZERO };
                let mut last_prune = Instant::now();
                // Fichiers déjà analysés sains.
                // Un fichier inchangé n'est pas ré-analysé (évite les rafales sur Temp).
                let mut clean: HashMap<PathBuf, nguba_engine::cache::Identity> = HashMap::new();
                // Fichiers confiés aux fils d'analyse, et date de la dernière lecture des gros.
                let mut reading: std::collections::HashSet<PathBuf> = Default::default();
                let mut queued = 0usize;
                let mut last_pick = Instant::now();
                // Événements perdus par Windows : à rattraper, depuis le dernier parcours.
                let mut lost = false;
                let mut walked: (Option<Instant>, SystemTime) = (None, SystemTime::now());
                let mut read_at: HashMap<PathBuf, Instant> = HashMap::new();
                // Opérations récentes (5 min) pour pouvoir défaire une attaque.
                let mut recent: std::collections::VecDeque<(u64, Option<u32>, FileOp, PathBuf)> = Default::default();
                while !stop2.load(Ordering::Relaxed) {
                    // Sans fil d'analyse, plus aucun fichier n'est lu : on s'arrête, et le
                    // service relance une surveillance neuve (voir `is_dead`).
                    if scanners.iter().any(JoinHandle::is_finished) {
                        break;
                    }
                    while let Ok(ev) = side_rx.try_recv() {
                        on_event(ev);
                    }
                    match rx.recv_timeout(Duration::from_millis(100)) {
                        Ok(Ok(ev)) => {
                            lost |= ev.need_rescan();
                            if behavior {
                                let ops: Vec<(FileOp, PathBuf)> = match ev.kind {
                                    EventKind::Create(_) => ev.paths.iter().map(|p| (FileOp::Create, p.clone())).collect(),
                                    EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
                                        rename_from = ev.paths.first().cloned();
                                        vec![]
                                    }
                                    EventKind::Modify(ModifyKind::Name(RenameMode::To)) => match (rename_from.take(), ev.paths.first()) {
                                        (Some(from), Some(to)) => vec![(FileOp::Rename { from: norm(&from) }, to.clone())],
                                        (None, Some(to)) => vec![(FileOp::Create, to.clone())],
                                        _ => vec![],
                                    },
                                    EventKind::Modify(ModifyKind::Name(RenameMode::Both)) if ev.paths.len() == 2 => {
                                        vec![(FileOp::Rename { from: norm(&ev.paths[0]) }, ev.paths[1].clone())]
                                    }
                                    EventKind::Modify(ModifyKind::Metadata(_)) => vec![],
                                    EventKind::Modify(_) => ev.paths.iter().map(|p| (FileOp::Write, p.clone())).collect(),
                                    EventKind::Remove(_) => ev.paths.iter().map(|p| (FileOp::Delete, p.clone())).collect(),
                                    _ => vec![],
                                };
                                for (op, path) in ops {
                                    if ignored.as_ref().is_some_and(|q| is_inside(&path, q)) {
                                        continue;
                                    }
                                    let path = norm(&path);
                                    if op == FileOp::Write && analyzer.is_canary(&path) && canary_intact(&path) {
                                        continue;
                                    }
                                    // Contenu lu tout de suite (le fichier peut être renommé ensuite).
                                    let probe = match op {
                                        FileOp::Write | FileOp::Create | FileOp::Rename { .. } if std::fs::metadata(&path).is_ok_and(|m| m.is_file() && !online::is_online_only(&m)) => nguba_behavior::probe_file(&path),
                                        _ => None,
                                    };
                                    deferred.push_back((Instant::now(), op, path, probe));
                                }
                                if last_prune.elapsed() > Duration::from_secs(60) {
                                    analyzer.prune(Instant::now());
                                    last_prune = Instant::now();
                                }
                            }
                            if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                                let arrival = matches!(ev.kind, EventKind::Create(_));
                                for p in ev.paths {
                                    if ignored.as_ref().is_some_and(|q| is_inside(&p, q)) {
                                        continue;
                                    }
                                    if arrival && std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                                        let _ = walk_tx.send((vec![p], None));
                                        continue;
                                    }
                                    pending.insert(p, (Instant::now(), 0));
                                }
                            }
                        }
                        Ok(Err(e)) => log::warn!("erreur de surveillance : {e}"),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }

                    while deferred.front().is_some_and(|(t, ..)| t.elapsed() >= delay) {
                        let (at, op, path, probe) = deferred.pop_front().unwrap();
                        let who = attributor.as_ref().and_then(|f| {
                            f(&path).or_else(|| match &op { FileOp::Rename { from } => f(from), _ => None })
                        });
                        if who.as_ref().is_some_and(|(pid, _)| *pid == own_pid) {
                            continue; // nos propres opérations (quarantaine...)
                        }
                        let pid = who.as_ref().map(|(p, _)| *p);
                        if docs.is_some() {
                            let t = now_secs();
                            while recent.front().is_some_and(|(s, ..)| s + 300 < t) || recent.len() > 200_000 {
                                recent.pop_front();
                            }
                            // Heure réelle de l'opération (l'attribution la retarde).
                            let real = t.saturating_sub(at.elapsed().as_secs());
                            recent.push_back((real, pid, op.clone(), path.clone()));
                        }
                        let act = FileActivity {
                            pid,
                            image: who.and_then(|(_, i)| i),
                            op,
                            path,
                            at,
                        };
                        if let Some(mut verdict) = analyzer.observe(act, probe) {
                            let actions = match (&responder, verdict.level) {
                                (Some(r), nguba_behavior::Level::Block) => r(&verdict),
                                _ => vec![],
                            };
                            let killed = match verdict.actor {
                                nguba_behavior::Actor::Process { pid } => actions.iter().any(|a| a == &killed_action(pid)),
                                _ => false,
                            };
                            let undo = (auto_restore && killed && verdict.level == nguba_behavior::Level::Block).then(|| {
                                let nguba_behavior::Actor::Process { pid } = verdict.actor else { unreachable!() };
                                let mine: Vec<&(u64, Option<u32>, FileOp, PathBuf)> = recent.iter().filter(|(_, p, ..)| *p == Some(pid)).collect();
                                let since = mine.iter().map(|(s, ..)| *s).min().unwrap_or_else(now_secs);
                                let touched: Vec<vault::Touched> = mine.iter().map(|(_, _, op, path)| vault::Touched { op: op.clone(), path: path.clone() }).collect();
                                (verdict.image.clone(), since, touched)
                            });
                            // Rien n'a été bloqué : le journal ne doit pas annoncer « Rançongiciel bloqué ».
                            if actions.iter().any(|a| a == ALLOWED_ACTION) {
                                verdict.level = nguba_behavior::Level::Alert;
                            }
                            on_event(MonitorEvent::Behavior { time: now_secs(), verdict, actions });
                            if let (Some((image, since, touched)), Some(v)) = (undo, &docs) {
                                let rep = vault::undo_attack(&lock(v), &touched, since);
                                for p in &rep.restored {
                                    clean.remove(p);
                                }
                                on_event(MonitorEvent::FilesRestored {
                                    time: now_secs(),
                                    image,
                                    restored: rep.restored.len(),
                                    failed: rep.failed.len(),
                                    set_aside: rep.set_aside.len(),
                                    samples: rep.restored.iter().take(10).cloned().collect(),
                                    errors: rep.failed.iter().take(10).map(|(p, e)| format!("{} : {e}", p.display())).collect(),
                                });
                            }
                        }
                    }

                    if lost && walked.0.is_none_or(|t| t.elapsed() > WALK_PAUSE) {
                        let since = walked.1.checked_sub(WALK_PAUSE).unwrap_or(UNIX_EPOCH);
                        let _ = walk_tx.send((watched.clone(), Some(since)));
                        walked = (Some(Instant::now()), SystemTime::now());
                        lost = false;
                    }
                    while pending.len() < PENDING_MAX {
                        let Ok(p) = found_rx.try_recv() else { break };
                        if !ignored.as_ref().is_some_and(|q| is_inside(&p, q)) {
                            pending.entry(p).or_insert_with(|| (Instant::now(), 0));
                        }
                    }

                    let mut results: Vec<(ScanEvent, Stamp, u32, Risky)> = Vec::new();
                    for Done { job, event, risky } in done_rx.try_iter() {
                        reading.remove(&job.path);
                        if !job.big {
                            queued -= 1;
                        } else if !matches!(event, Some(ScanEvent::Error { .. })) || job.tries >= 10 {
                            read_at.retain(|_, t| t.elapsed() < REREAD);
                            read_at.insert(job.path, Instant::now());
                        }
                        results.extend(event.map(|ev| (ev, job.stamp, job.tries, risky)));
                    }
                    // Pas à chaque événement : en pleine rafale, le tri coûterait trop cher.
                    let mut ready: Vec<(bool, Instant, PathBuf)> = Vec::new();
                    if queued < QUEUE && last_pick.elapsed() >= Duration::from_millis(50) {
                        last_pick = Instant::now();
                        ready.extend(pending.iter().filter(|(_, (t, _))| t.elapsed() >= settle).map(|(p, (t, _))| (!is_exe_name(p), *t, p.clone())));
                        ready.sort_unstable();
                    }
                    for (_, _, path) in ready {
                        if queued >= QUEUE {
                            break;
                        }
                        let (since, tries) = pending.remove(&path).unwrap();
                        let Ok(meta) = std::fs::metadata(&path) else { continue };
                        if !meta.is_file() {
                            continue; // supprimé entre-temps, ou dossier
                        }
                        if online::is_online_only(&meta) {
                            // Sera analysé quand il arrivera sur le disque, même à date et taille égales.
                            clean.remove(&path);
                            continue;
                        }
                        let stamp = nguba_engine::cache::identity(&path);
                        if stamp.is_some() && clean.get(&path) == stamp.as_ref() {
                            continue;
                        }
                        if reading.contains(&path) {
                            // Changé pendant sa lecture : à relire ensuite.
                            pending.insert(path, (Instant::now(), tries));
                            continue;
                        }
                        let big = engine.is_big(meta.len());
                        if big {
                            // Un gros fichier met longtemps à arriver : on attend plus
                            // longtemps qu'il soit complet.
                            if since.elapsed() < settle * 10 {
                                pending.insert(path, (since, tries));
                                continue;
                            }
                            if read_at.get(&path).is_some_and(|t| t.elapsed() <= REREAD) && nguba_engine::big::holds_other_files(&path) {
                                continue;
                            }
                        } else {
                            queued += 1;
                        }
                        reading.insert(path.clone());
                        let _ = if big { &big_tx } else { &small_tx }.send(Job { path, stamp, tries, big });
                    }
                    for (event, stamp, tries, risky) in results {
                        match event {
                            ScanEvent::Scanned(r) => {
                                let path = r.path;
                                // Score de risque d'un nouvel exécutable.
                                if let Some((alert, quar)) = risk {
                                    if let Some(rr) = risky {
                                        if !engine.is_allowed(&rr.sha256) {
                                            // Une bibliothèque sert souvent à un programme sain : signalée, jamais enlevée d'office.
                                            let qid = if quar > 0 && rr.score >= quar && !is_library(&path) {
                                                vault.as_ref().and_then(|q| {
                                                    let det = Detection {
                                                        rule: "Heuristique.ScoreDeRisque".into(),
                                                        namespace: "risk".into(),
                                                        description: Some(format!("score {} / 100", rr.score)),
                                                        author: None,
                                                    };
                                                    q.add(&path, &[det]).ok().map(|e| e.id)
                                                })
                                            } else {
                                                None
                                            };
                                            on_event(risky_event(path.clone(), &rr, alert, qid));
                                        }
                                    }
                                }
                                if let Some(st) = stamp {
                                    if clean.len() > 50_000 {
                                        clean.clear();
                                    }
                                    clean.insert(path, st);
                                }
                            }
                            ScanEvent::Skipped { path, .. } => {
                                if let Some(st) = stamp {
                                    if clean.len() > 50_000 {
                                        clean.clear();
                                    }
                                    clean.insert(path, st);
                                }
                            }
                            ScanEvent::Error { path, error } => {
                                // Souvent : fichier encore ouvert par le programme qui l'écrit.
                                if tries < 10 {
                                    pending.insert(path, (Instant::now(), tries + 1));
                                } else {
                                    on_event(MonitorEvent::ScanError { path, error });
                                }
                            }
                        }
                    }
                }
                // Une menace isolée au dernier moment doit quand même être inscrite au journal.
                drop((small_tx, big_tx));
                for t in scanners {
                    let _ = t.join();
                }
                while let Ok(ev) = side_rx.try_recv() {
                    on_event(ev);
                }
                on_event(MonitorEvent::Stopped);
            })
            .expect("impossible de créer le thread de surveillance");

        Ok(Self { stop, worker: Some(worker) })
    }

    /// La surveillance s'est-elle arrêtée sans qu'on le lui demande ?
    pub fn is_dead(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Arrête la surveillance et attend la fin du thread.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Texte d'action produit par le répondeur quand l'utilisateur a autorisé ce
/// programme : rien n'est arrêté, l'activité reste signalée.
pub const ALLOWED_ACTION: &str = "programme autorisé par vous : alerte seulement";

/// Texte d'action produit par le répondeur quand il a arrêté le processus.
pub fn killed_action(pid: u32) -> String {
    format!("processus {pid} arrêté")
}

fn is_library(p: &Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("dll"))
}

fn is_exe_name(p: &Path) -> bool {
    let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    matches!(ext.as_str(), "exe" | "scr" | "com" | "pif" | "cpl") || is_library(p)
}

/// Première sauvegarde : parcourt les dossiers protégés, doucement.
fn baseline(v: &Mutex<vault::Vault>, folders: &[PathBuf], stop: &AtomicBool) {
    let mut stack: Vec<PathBuf> = folders.to_vec();
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_symlink() {
                continue; // jonctions (« Ma musique »...) : évite les boucles
            }
            if ft.is_dir() {
                stack.push(p);
                continue;
            }
            let meta = e.metadata().ok();
            if meta.as_ref().is_some_and(online::is_online_only) {
                continue;
            }
            let size = meta.map_or(0, |m| m.len());
            {
                let mut g = lock(v);
                if !g.should_protect(&p, folders) {
                    continue;
                }
                let _ = g.backup(&p);
            }
            // Ménage les disques : ~1 ms par fichier + 4 ms par Mo.
            std::thread::sleep(Duration::from_millis(1 + size / (256 * 1024)));
        }
    }
}

fn is_inside(path: &Path, dir: &Path) -> bool {
    let p = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    p.starts_with(dir) || path.starts_with(dir)
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;

    fn eicar() -> Vec<u8> {
        let a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-";
        let b = "ANTIVIRUS-TEST-FILE!$H+H*";
        format!("{a}{b}").into_bytes()
    }

    /// Un gros programme infecté est isolé sans bloquer la surveillance ; une
    /// grosse archive, qui peut contenir des données, reste en place.
    #[test]
    fn big_files_are_read_in_real_time() {
        let work = tempfile::tempdir().unwrap();
        let q = Quarantine::open(work.path().join("q")).unwrap();
        let watched = work.path().join("w");
        fs::create_dir(&watched).unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let opts = MonitorOptions::new(vec![watched.clone()], Duration::from_millis(50), Some(q));
        let mon = Monitor::start(Arc::new(Engine::new().unwrap()), opts, move |e| ev2.lock().unwrap().push(e)).unwrap();
        let (bad, zip, small) = (watched.join("facture.com"), watched.join("tout.zip"), watched.join("petit.com"));
        for p in [&bad, &zip] {
            let f = fs::File::create(p).unwrap();
            std::io::Write::write_all(&mut &f, &eicar()).unwrap();
            f.set_len(nguba_engine::DEFAULT_MAX_FILE_SIZE + 1).unwrap();
        }
        fs::write(&small, eicar()).unwrap();
        let threats = || events.lock().unwrap().iter().filter(|e| matches!(e, MonitorEvent::Threat { .. })).count();
        for _ in 0..600 {
            if threats() == 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        mon.stop();
        let events = events.lock().unwrap();
        let of = |p: &Path| {
            let found = events.iter().find_map(|e| match e {
                MonitorEvent::Threat { path, quarantine_id, held, .. } if path == p => Some((quarantine_id.is_some(), *held)),
                _ => None,
            });
            found.unwrap_or_else(|| panic!("{p:?} : {events:?}"))
        };
        assert_eq!((of(&small), of(&bad)), ((true, None), (true, None)));
        assert_eq!(of(&zip), (false, Some(HeldKind::Review)));
        assert!(!bad.exists() && zip.exists());
    }

    /// Une bibliothèque reçoit aussi un score, mais n'est jamais enlevée d'office.
    #[test]
    fn risky_library_is_reported_but_left_in_place() {
        let work = tempfile::tempdir().unwrap();
        let q = Quarantine::open(work.path().join("q")).unwrap();
        let watched = work.path().join("w");
        fs::create_dir(&watched).unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let mut opts = MonitorOptions::new(vec![watched.clone()], Duration::from_millis(100), Some(q));
        opts.risk = Some((1, 1));
        let mon = Monitor::start(Arc::new(Engine::new().unwrap()), opts, move |e| ev2.lock().unwrap().push(e)).unwrap();
        let pe = nguba_engine::risk::synthetic_pe(b".text\0\0\0", &[0x90; 4096], &[]);
        fs::write(watched.join("a.dll"), &pe).unwrap();
        fs::write(watched.join("b.exe"), &pe).unwrap();
        let t = Instant::now();
        let risky = |ev: &Vec<MonitorEvent>| ev.iter().filter(|e| matches!(e, MonitorEvent::RiskyFile { .. })).count();
        while risky(&events.lock().unwrap()) < 2 && t.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(50));
        }
        mon.stop();
        assert_eq!(risky(&events.lock().unwrap()), 2);
        assert!(watched.join("a.dll").exists());
        assert!(!watched.join("b.exe").exists());
    }

    #[test]
    fn a_dubious_tool_is_left_to_the_user() {
        let det = |rule: &str, ns: &str| Detection { rule: rule.into(), namespace: ns.into(), description: None, author: None };
        let p = Path::new("absent.exe");
        let kind = |s: &nguba_privacy::signature::Signature, d: &[Detection]| hold_back_signed(&|_: &Path| s.clone(), p, d).map(|h| h.kind);
        let signed = nguba_privacy::signature::Signature::Signed { publisher: "AVG".into(), catalog: false };
        let bad = nguba_privacy::signature::Signature::Invalid { reason: "modifié".into() };
        let none = nguba_privacy::signature::Signature::Unsigned;
        let (tool, community, exact) = (det("Outil_Activateur_KMS", "nguba/x.yar"), det("MALPEDIA_Win_Snake_Disk_Auto", "sources/x.yar"), det("Adware_Win64_Neoreklami_Exact", "nguba/y.yar"));
        // Signé par un éditeur : signalé, mais plus compté comme une menace.
        assert_eq!(kind(&signed, std::slice::from_ref(&tool)), Some(HeldKind::LikelyFalse));
        assert_eq!(kind(&signed, std::slice::from_ref(&community)), Some(HeldKind::LikelyFalse));
        for s in [&none, &bad] {
            assert_eq!(kind(s, std::slice::from_ref(&tool)), Some(HeldKind::Review));
            assert_eq!(kind(s, std::slice::from_ref(&community)), None);
            assert_eq!(kind(s, &[tool.clone(), community.clone()]), None);
        }
        // Une règle précise de NGUBA l'emporte, même sur un fichier signé.
        assert_eq!(kind(&signed, &[community, exact]), None);
        assert!(hold_back(p, &[det("Outil_Activateur_KMS", "nguba/outil_activateur_kms.yar")]).is_some());
        // Un vrai virus reconnu en plus : quarantaine normale.
        assert!(hold_back(p, &[det("Outil_Activateur_KMS", "x"), det("Adware_Win64_Neoreklami_Exact", "y")]).is_none());
    }

    #[test]
    fn new_eicar_file_is_quarantined() {
        let work = tempfile::tempdir().unwrap();
        let watched = work.path().join("telechargements");
        fs::create_dir(&watched).unwrap();
        let q = Quarantine::open(work.path().join("q")).unwrap();

        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let mon = Monitor::start(
            Arc::new(Engine::new().unwrap()),
            MonitorOptions::new(vec![watched.clone()], Duration::from_millis(300), Some(q)),
            move |e| ev2.lock().unwrap().push(e),
        )
        .unwrap();

        fs::write(watched.join("sain.txt"), b"bonjour").unwrap();
        fs::create_dir(watched.join("sous")).unwrap();
        std::thread::sleep(Duration::from_millis(200)); // laisse le temps de voir le sous-dossier
        let bad = watched.join("sous").join("eicar.com");
        fs::write(&bad, eicar()).unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        while bad.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        mon.stop();

        assert!(!bad.exists(), "le fichier EICAR aurait dû être mis en quarantaine");
        assert!(watched.join("sain.txt").exists());
        let ev = events.lock().unwrap();
        let threats: Vec<_> = ev.iter().filter(|e| matches!(e, MonitorEvent::Threat { .. })).collect();
        assert_eq!(threats.len(), 1, "{ev:?}");
        assert!(matches!(threats[0], MonitorEvent::Threat { quarantine_id: Some(_), .. }));
        assert!(matches!(ev.last(), Some(MonitorEvent::Stopped)));
    }

    #[test]
    fn ransomware_like_activity_is_detected() {
        let work = tempfile::tempdir().unwrap();
        let watched = work.path().join("docs");
        fs::create_dir(&watched).unwrap();
        for i in 0..40 {
            fs::write(watched.join(format!("doc{i}.txt")), "Bonjour, ceci est un document normal. ".repeat(50)).unwrap();
        }
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let mut opts = MonitorOptions::new(vec![watched.clone()], Duration::from_millis(300), None);
        opts.canaries = true;
        let mon = Monitor::start(Arc::new(Engine::new().unwrap()), opts, move |e| ev2.lock().unwrap().push(e)).unwrap();
        assert!(watched.join(CANARY_NAMES[0]).exists());
        std::thread::sleep(Duration::from_millis(300));

        // « Chiffre » les fichiers : contenu pseudo-aléatoire puis renommage en .locked.
        let mut x: u32 = 12345;
        for i in 0..40 {
            let p = watched.join(format!("doc{i}.txt"));
            let data: Vec<u8> = (0..2000).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
            fs::write(&p, data).unwrap();
            fs::rename(&p, watched.join(format!("doc{i}.txt.locked"))).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let found = loop {
            let ev = events.lock().unwrap();
            if let Some(v) = ev.iter().find_map(|e| match e { MonitorEvent::Behavior { verdict, .. } if verdict.level == nguba_behavior::Level::Block => Some(verdict.clone()), _ => None }) {
                break Some(v);
            }
            drop(ev);
            if Instant::now() > deadline { break None; }
            std::thread::sleep(Duration::from_millis(100));
        };
        mon.stop();
        let v = found.expect("comportement de rançongiciel non détecté");
        assert!(v.score >= nguba_behavior::BLOCK_SCORE, "{v:?}");
    }

    #[test]
    fn ransomware_is_stopped_and_files_restored_from_vault() {
        let work = tempfile::tempdir().unwrap();
        let watched = norm(&work.path().join("Documents"));
        fs::create_dir(&watched).unwrap();
        let originals: Vec<String> = (0..30).map(|i| format!("Document {i} : contenu important. ").repeat(40)).collect();
        for (i, t) in originals.iter().enumerate() {
            fs::write(watched.join(format!("doc{i}.txt")), t).unwrap();
        }
        let cfg = vault::VaultConfig { folders: vec![watched.clone()], ..Default::default() };
        let v = Arc::new(Mutex::new(vault::Vault::open(&work.path().join("data"), cfg).unwrap()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let mut opts = MonitorOptions::new(vec![watched.clone()], Duration::from_millis(300), None);
        opts.vault = Some(v.clone());
        // Tout est attribué au « processus » 4242, que le répondeur « arrête ».
        opts.attributor = Some(Arc::new(|_p: &Path| Some((4242, Some(PathBuf::from("C:/x/evil.exe"))))));
        opts.responder = Some(Arc::new(|_v: &Verdict| vec![killed_action(4242)]));
        let mon = Monitor::start(Arc::new(Engine::new().unwrap()), opts, move |e| ev2.lock().unwrap().push(e)).unwrap();
        // Attend la première sauvegarde.
        let deadline = Instant::now() + Duration::from_secs(20);
        while !events.lock().unwrap().iter().any(|e| matches!(e, MonitorEvent::VaultReady { .. })) {
            assert!(Instant::now() < deadline, "première sauvegarde trop longue");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(v.lock().unwrap().stats().files, 30);
        std::thread::sleep(Duration::from_millis(1100)); // versions datées d'avant l'attaque

        let mut x: u32 = 777;
        for i in 0..30 {
            let p = watched.join(format!("doc{i}.txt"));
            let data: Vec<u8> = (0..2000).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
            fs::write(&p, data).unwrap();
            fs::rename(&p, watched.join(format!("doc{i}.txt.locked"))).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        let restored = loop {
            if let Some(r) = events.lock().unwrap().iter().find_map(|e| match e { MonitorEvent::FilesRestored { restored, .. } => Some(*restored), _ => None }) {
                break Some(r);
            }
            if Instant::now() > deadline { break None; }
            std::thread::sleep(Duration::from_millis(100));
        };
        // Laisse le temps à la fin de l'attaque d'être vue (les derniers fichiers).
        std::thread::sleep(Duration::from_millis(500));
        mon.stop();
        let restored = restored.expect("aucune restauration");
        assert!(restored >= 1, "{restored}");
        // Tous les fichiers touchés avant le blocage sont revenus ; les copies chiffrées sont mises de côté.
        let back = (0..30).filter(|i| fs::read_to_string(watched.join(format!("doc{i}.txt"))).ok().as_deref() == Some(originals[*i].as_str())).count();
        assert_eq!(back, restored, "fichiers restaurés = fichiers revenus intacts");
        // Aucun fichier perdu : chacun est soit revenu intact, soit encore sous sa forme
        // chiffrée. Les deux peuvent coexister ici : l'« attaque » est jouée par le test
        // lui-même, qui ne peut pas être arrêté et peut renommer un fichier pendant sa
        // restauration (un vrai rançongiciel est tué avant).
        let lost: Vec<usize> = (0..30)
            .filter(|i| {
                let ok = fs::read_to_string(watched.join(format!("doc{i}.txt"))).ok().as_deref() == Some(originals[*i].as_str());
                !ok && !watched.join(format!("doc{i}.txt.locked")).exists()
            })
            .collect();
        assert!(lost.is_empty(), "fichiers perdus : {lost:?}");
    }

    /// Un programme autorisé qui chiffre des fichiers travaille sans être arrêté ni
    /// défait, mais son activité reste visible dans le journal.
    #[test]
    fn allowed_program_is_reported_but_not_undone() {
        let work = tempfile::tempdir().unwrap();
        let watched = norm(&work.path().join("Documents"));
        fs::create_dir(&watched).unwrap();
        for i in 0..40 {
            fs::write(watched.join(format!("doc{i}.txt")), "Bonjour, ceci est un document normal. ".repeat(50)).unwrap();
        }
        let cfg = vault::VaultConfig { folders: vec![watched.clone()], ..Default::default() };
        let v = Arc::new(Mutex::new(vault::Vault::open(&work.path().join("data"), cfg).unwrap()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let (ev2, calls) = (events.clone(), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let mut opts = MonitorOptions::new(vec![watched.clone()], Duration::from_millis(300), None);
        opts.vault = Some(v);
        opts.attributor = Some(Arc::new(|_p: &Path| Some((4242, Some(PathBuf::from("C:/x/coffre.exe"))))));
        let c2 = calls.clone();
        opts.responder = Some(Arc::new(move |v: &Verdict| {
            assert_eq!(v.level, nguba_behavior::Level::Block);
            c2.fetch_add(1, Ordering::Relaxed);
            vec![ALLOWED_ACTION.into()]
        }));
        let mon = Monitor::start(Arc::new(Engine::new().unwrap()), opts, move |e| ev2.lock().unwrap().push(e)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !events.lock().unwrap().iter().any(|e| matches!(e, MonitorEvent::VaultReady { .. })) {
            assert!(Instant::now() < deadline, "première sauvegarde trop longue");
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut x: u32 = 99;
        for i in 0..40 {
            let p = watched.join(format!("doc{i}.txt"));
            let data: Vec<u8> = (0..2000).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
            fs::write(&p, data).unwrap();
            fs::rename(&p, watched.join(format!("doc{i}.txt.enc"))).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        while calls.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_millis(500));
        mon.stop();
        assert!(calls.load(Ordering::Relaxed) > 0, "chiffrement non vu");
        let ev = events.lock().unwrap();
        assert!(ev.iter().any(|e| matches!(e, MonitorEvent::Behavior { actions, .. } if actions.iter().any(|a| a == ALLOWED_ACTION))), "activité invisible");
        assert!(!ev.iter().any(|e| matches!(e, MonitorEvent::Behavior { verdict, .. } if verdict.level == nguba_behavior::Level::Block)));
        assert!(!ev.iter().any(|e| matches!(e, MonitorEvent::FilesRestored { .. })), "travail défait");
        assert!((0..40).all(|i| watched.join(format!("doc{i}.txt.enc")).exists()));
    }

    #[test]
    fn missing_folder_is_reported_not_fatal() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        let mon = Monitor::start(
            Arc::new(Engine::new().unwrap()),
            MonitorOptions::new(vec![PathBuf::from("/n/existe/pas")], Duration::from_millis(100), None),
            move |e| ev2.lock().unwrap().push(e),
        )
        .unwrap();
        mon.stop();
        assert!(matches!(events.lock().unwrap()[0], MonitorEvent::WatchFailed { .. }));
    }
}
