//! Moteur d'analyse de NGUBA.
//!
//! - [`Engine`] compile les règles YARA-X (intégrées + éventuellement un dossier
//!   de règles supplémentaires) et analyse fichiers, dossiers ou octets en mémoire.
//! - [`quarantine`] isole les fichiers détectés dans un coffre où ils ne peuvent
//!   plus être exécutés, et permet de les restaurer.

pub mod allow;
pub mod big;
pub mod bundle;
pub mod cache;
pub mod elevout;
pub mod eval;
pub mod legacy;
pub mod online;
pub mod places;
pub mod quarantine;
pub mod risk;
pub mod safefs;
pub mod sources;
pub mod targets;
pub mod trustenv;

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

/// Durée maximale d'analyse d'un contenu par les règles.
pub const SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
use walkdir::WalkDir;

/// Taille lue d'un bloc par défaut (100 Mo). Les fichiers plus gros sont lus par
/// morceaux (voir [`big`]).
pub const DEFAULT_MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("erreur de compilation des règles ({origin}) : {message}")]
    Compile { origin: String, message: String },
    #[error("erreur d'entrée/sortie sur {path} : {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("erreur d'analyse : {0}")]
    Scan(String),
}

/// Une règle qui a reconnu le contenu analysé.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Detection {
    /// Nom de la règle (ex. `EICAR_Test_File`).
    pub rule: String,
    /// Espace de noms : `builtin` ou le nom du fichier de règles externe.
    pub namespace: String,
    /// Champ `description` de la règle s'il existe.
    pub description: Option<String>,
    /// Auteur de la règle (affiché avec chaque détection : exigé par la licence DRL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
}

/// Résultat de l'analyse d'un fichier.
#[derive(Debug, Clone, Serialize)]
pub struct FileReport {
    pub path: PathBuf,
    pub size: u64,
    /// Vide si le fichier n'a pas été lu en entier et que rien n'a été détecté.
    pub sha256: String,
    pub detections: Vec<Detection>,
    /// Fichier inchangé depuis un verdict sain : pas relu (cache des verdicts).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cached: bool,
    /// Un gros fichier n'est pas toujours lu en entier.
    #[serde(skip_serializing_if = "big::Coverage::is_full")]
    pub coverage: big::Coverage,
}

impl Detection {
    /// Règle d'une base communautaire (non écrite ni signée par NGUBA).
    pub fn is_community(&self) -> bool {
        self.namespace.starts_with("sources/")
    }

    /// Outil douteux plutôt que virus (activateur pirate...) : signalé, mais
    /// jamais mis en quarantaine d'office. Convention de nommage des règles.
    pub fn is_tool(&self) -> bool {
        !self.is_community() && self.rule.starts_with("Outil_")
    }
}

impl FileReport {
    pub fn is_infected(&self) -> bool {
        !self.detections.is_empty()
    }
}

/// Pourquoi un élément n'a pas été analysé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// Lien, jonction, périphérique...
    NotAFile,
    /// Contenu absent du disque (OneDrive, téléphone) : voir [`online`].
    OnlineOnly,
}

/// Ce qui peut arriver à chaque élément rencontré pendant une analyse.
#[derive(Debug)]
pub enum ScanEvent {
    /// Fichier analysé (sain ou infecté).
    Scanned(FileReport),
    /// Fichier ignoré volontairement (lien, en ligne seulement...).
    Skipped { path: PathBuf, why: SkipReason, reason: String },
    /// Fichier illisible (droits insuffisants, verrouillé...).
    Error { path: PathBuf, error: String },
}

/// Moteur d'analyse : contient les règles compilées.
pub struct Engine {
    rules: yara_x::Rules,
    rule_count: usize,
    rules_version: u64,
    max_file_size: u64,
    pub(crate) big: big::Limits,
    /// Un seul gros fichier à la fois : mémoire et disque sont ménagés.
    one_big: std::sync::Mutex<()>,
    /// Empreinte du jeu de règles (sources compilées), clé du cache des verdicts.
    fingerprint: String,
    cache: Option<std::sync::Arc<cache::VerdictCache>>,
    /// Dossier de la liste des fichiers autorisés par l'utilisateur.
    allow_dir: Option<PathBuf>,
}

/// Empreinte d'un jeu de règles : SHA-256 des chemins et sources.
fn unpack_rules(packed: &[u8]) -> Option<Vec<u8>> {
    /// Bien au-delà de la taille réelle (environ 10 Mo).
    const MAX: u64 = 256 * 1024 * 1024;
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(packed).take(MAX).read_to_end(&mut out).ok()?;
    Some(out)
}

fn bundle_fingerprint(b: &bundle::RuleBundle, extra: &[(String, String)]) -> String {
    let mut h = Sha256::new();
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    for (p, s) in b.files.iter().map(|f| (f.path.as_str(), f.source.as_str())).chain(extra.iter().map(|(a, b)| (a.as_str(), b.as_str()))) {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
        h.update((s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    }
    hex::encode(&h.finalize()[..16])
}

impl Engine {
    /// Crée un moteur avec les règles intégrées à l'exécutable.
    pub fn new() -> Result<Self, EngineError> {
        Self::from_bundle(&bundle::RuleBundle::embedded(), None)
    }

    /// Règles intégrées + fichiers `.yar`/`.yara` de `extra_dir`.
    pub fn with_extra_rules(extra_dir: Option<&Path>) -> Result<Self, EngineError> {
        Self::from_bundle(&bundle::RuleBundle::embedded(), extra_dir)
    }

    /// Charge les règles les plus récentes (intégrées ou mises à jour dans
    /// `data_dir`) + éventuellement un dossier de règles personnelles.
    pub fn load(data_dir: &Path, extra_dir: Option<&Path>) -> Result<Self, EngineError> {
        let mut e = match Self::from_bundle(&bundle::effective(data_dir), extra_dir) {
            Ok(e) => e,
            // Base communautaire refusée par cette version du moteur : les règles de
            // Nguba seules valent mieux que pas de protection du tout.
            Err(_) => Self::from_bundle(&bundle::best(data_dir), extra_dir).or_else(|_| Self::from_bundle(&bundle::RuleBundle::embedded(), extra_dir))?,
        };
        e.allow_dir = Some(data_dir.to_path_buf());
        Ok(e)
    }

    /// Comme [`Engine::load`], mais réutilise les règles déjà compilées
    /// enregistrées dans `cache_file` si elles correspondent au même jeu de
    /// règles. La compilation (plusieurs secondes de CPU) n'a donc lieu
    /// qu'une fois par version des règles.
    ///
    /// Le fichier est compressé : en clair, il contient les motifs de tous les
    /// virus recherchés et une analyse de l'ordinateur le mettait en quarantaine.
    /// Il reste analysé comme les autres (aucun dossier n'est exclu pour lui).
    pub fn load_cached(data_dir: &Path, cache_file: &Path) -> Result<Self, EngineError> {
        let b = bundle::effective(data_dir);
        let total: usize = b.files.iter().map(|f| f.path.len() + f.source.len()).sum();
        let key = format!(
            "NGUBA-RULES-CACHE-GZ {} {} {} {}\n",
            env!("CARGO_PKG_VERSION"),
            b.version,
            b.files.len(),
            total
        );
        if let Ok(bytes) = fs::read(cache_file) {
            if let Some(body) = bytes.strip_prefix(key.as_bytes()).and_then(unpack_rules) {
                if let Ok(rules) = yara_x::Rules::deserialize(&body) {
                    let rule_count = rules.iter().count();
                    return Ok(Self {
                        rules,
                        rule_count,
                        rules_version: b.version,
                        max_file_size: DEFAULT_MAX_FILE_SIZE,
            big: Default::default(),
            one_big: Default::default(),
                        fingerprint: bundle_fingerprint(&b, &[]),
                        cache: None,
                        allow_dir: Some(data_dir.to_path_buf()),
                    });
                }
            }
        }
        let mut engine = Self::from_bundle(&b, None)?;
        engine.allow_dir = Some(data_dir.to_path_buf());
        if let Ok(body) = engine.rules.serialize() {
            if let Some(dir) = cache_file.parent() {
                let _ = fs::create_dir_all(dir);
            }
            let tmp = cache_file.with_extension("tmp");
            let mut gz = flate2::write::GzEncoder::new(key.into_bytes(), flate2::Compression::fast());
            let packed = gz.write_all(&body).and_then(|()| gz.finish());
            if packed.and_then(|data| fs::write(&tmp, data)).is_ok() {
                let _ = fs::rename(&tmp, cache_file);
            }
        }
        Ok(engine)
    }

    /// Compile un paquet de règles (chaque fichier a son propre espace de noms,
    /// ex. `nguba/eicar`) + les fichiers de `extra_dir`.
    pub fn from_bundle(b: &bundle::RuleBundle, extra_dir: Option<&Path>) -> Result<Self, EngineError> {
        let mut compiler = yara_x::Compiler::new();
        // Pas d'`include` : une règle ne doit jamais faire lire un autre fichier.
        compiler.enable_includes(false);
        for f in &b.files {
            let ns = f.path.rsplit_once('.').map(|(a, _)| a).unwrap_or(&f.path);
            compiler.new_namespace(ns);
            compiler
                .add_source(yara_x::SourceCode::from(f.source.as_str()).with_origin(f.path.clone()))
                .map_err(|e| EngineError::Compile { origin: f.path.clone(), message: e.to_string() })?;
        }
        let rules_version = b.version;
        let mut extra_sources: Vec<(String, String)> = Vec::new();

        if let Some(dir) = extra_dir {
            let mut files: Vec<PathBuf> = WalkDir::new(dir)
                .into_iter()
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_file())
                .map(|e| e.into_path())
                .filter(|p| {
                    matches!(
                        p.extension().and_then(|x| x.to_str()).map(str::to_ascii_lowercase).as_deref(),
                        Some("yar") | Some("yara")
                    )
                })
                .collect();
            files.sort();
            for file in files {
                let src = fs::read_to_string(&file).map_err(|source| EngineError::Io {
                    path: file.clone(),
                    source,
                })?;
                let ns = file
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("extra")
                    .to_string();
                compiler.new_namespace(&ns);
                compiler
                    .add_source(yara_x::SourceCode::from(src.as_str()).with_origin(file.display().to_string()))
                    .map_err(|e| EngineError::Compile {
                        origin: file.display().to_string(),
                        message: e.to_string(),
                    })?;
                extra_sources.push((file.display().to_string(), src));
            }
        }

        let rules = compiler.build();
        let rule_count = rules.iter().count();
        Ok(Self {
            rules,
            rule_count,
            rules_version,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            big: Default::default(),
            one_big: Default::default(),
            fingerprint: bundle_fingerprint(b, &extra_sources),
            cache: None,
            allow_dir: None,
        })
    }

    /// Empreinte du jeu de règles chargé.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Ouvre (ou crée) le cache des verdicts enregistré dans `path` et l'utilise
    /// pour les analyses suivantes. Il faut appeler [`Engine::save_cache`] à la fin.
    pub fn use_cache_file(&mut self, path: &Path) -> std::sync::Arc<cache::VerdictCache> {
        let c = std::sync::Arc::new(cache::VerdictCache::open(path, &self.fingerprint));
        self.cache = Some(c.clone());
        c
    }

    /// Utilise un cache déjà ouvert (ignoré s'il a été fait avec d'autres règles).
    pub fn set_cache(&mut self, c: Option<std::sync::Arc<cache::VerdictCache>>) {
        self.cache = c.filter(|c| c.fingerprint() == self.fingerprint);
    }

    pub fn cache(&self) -> Option<&cache::VerdictCache> {
        self.cache.as_deref()
    }

    /// Enregistre le cache des verdicts (s'il y en a un).
    pub fn save_cache(&self) {
        if let Some(c) = &self.cache {
            let _ = c.save();
        }
    }

    /// L'utilisateur a-t-il déclaré ce contenu sain (voir [`allow`]) ?
    pub fn is_allowed(&self, sha256: &str) -> bool {
        match &self.allow_dir {
            Some(d) => allow::contains(d, sha256),
            None => allow::is_own_program(sha256),
        }
    }

    /// Change la taille au-delà de laquelle un fichier est lu par morceaux.
    pub fn set_max_file_size(&mut self, bytes: u64) {
        self.max_file_size = bytes;
    }

    /// Version du jeu de règles chargé (AAAAMMJJNN).
    pub fn rules_version(&self) -> u64 {
        self.rules_version
    }

    /// Nombre de règles chargées.
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Analyse un contenu en mémoire et renvoie les règles qui l'ont reconnu.
    pub fn scan_bytes(&self, data: &[u8]) -> Result<Vec<Detection>, EngineError> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        // Un fichier piégé pour faire tourner une règle très longtemps ne doit
        // pas geler l'analyse en temps réel (le service serait aveuglé).
        scanner.set_timeout(SCAN_TIMEOUT);
        let results = scanner
            .scan(data)
            .map_err(|e| EngineError::Scan(e.to_string()))?;
        Ok(results
            .matching_rules()
            .map(|r| Detection {
                rule: r.identifier().to_string(),
                namespace: r.namespace().to_string(),
                description: r.metadata().find_map(|(k, v)| match (k, v) {
                    ("description", yara_x::MetaValue::String(s)) => Some(s.to_string()),
                    _ => None,
                }),
                author: r.metadata().find_map(|(k, v)| match (k, v) {
                    ("author", yara_x::MetaValue::String(s)) => Some(s.to_string()),
                    _ => None,
                }),
            })
            .collect())
    }

    /// Analyse un seul fichier.
    pub fn scan_file(&self, path: &Path) -> ScanEvent {
        self.scan_file_cancellable(path, &AtomicBool::new(false))
    }

    /// Un gros fichier sera-t-il lu par morceaux ? Sa lecture peut durer.
    pub fn is_big(&self, size: u64) -> bool {
        size > self.max_file_size
    }

    /// Comme [`Engine::scan_file`] ; la lecture d'un gros fichier s'arrête dès que
    /// `cancel` passe à `true` (le résultat est alors une erreur).
    pub fn scan_file_cancellable(&self, path: &Path, cancel: &AtomicBool) -> ScanEvent {
        // Un fichier piégé qui ferait planter un lecteur de format ne doit pas
        // emporter toute la protection : il devient une simple erreur.
        guarded(|| self.scan_one(path, cancel)).unwrap_or_else(|| ScanEvent::Error { path: path.into(), error: "fichier impossible à lire (format anormal)".into() })
    }

    fn scan_one(&self, path: &Path, cancel: &AtomicBool) -> ScanEvent {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => return ScanEvent::Error { path: path.into(), error: e.to_string() },
        };
        if !meta.is_file() {
            return ScanEvent::Skipped { path: path.into(), why: SkipReason::NotAFile, reason: "pas un fichier normal".into() };
        }
        // Avant tout le reste : le lire le ferait télécharger.
        if online::is_online_only(&meta) {
            return ScanEvent::Skipped { path: path.into(), why: SkipReason::OnlineOnly, reason: "en ligne seulement, non téléchargé".into() };
        }
        // Identité relevée AVANT la lecture : si le fichier change pendant
        // qu'on le lit, l'entrée enregistrée ne correspondra plus.
        let ident = self.cache.as_ref().and_then(|_| cache::identity(path));
        if let (Some(c), Some(id)) = (&self.cache, &ident) {
            if let Some(h) = c.lookup(path, id) {
                return ScanEvent::Scanned(FileReport {
                    path: path.into(),
                    size: id.size,
                    sha256: hex::encode(h),
                    detections: vec![],
                    cached: true,
                    coverage: Default::default(),
                });
            }
        }
        let stopped = || ScanEvent::Error { path: path.into(), error: "analyse arrêtée".into() };
        let read = if self.is_big(meta.len()) {
            let _one = self.one_big.lock().unwrap_or_else(|e| e.into_inner());
            match big::scan(path, &self.big, cancel, |d| self.scan_bytes(d)) {
                Ok(Some(o)) => Ok(o),
                Ok(None) => return stopped(),
                Err(e) => Err(e.to_string()),
            }
        } else {
            fs::read(path).map_err(|e| e.to_string()).and_then(|data| {
                Ok(big::Outcome {
                    detections: self.scan_bytes(&data).map_err(|e| e.to_string())?,
                    size: data.len() as u64,
                    sha256: Some(Sha256::digest(&data).into()),
                    coverage: Default::default(),
                })
            })
        };
        match read {
            Ok(big::Outcome { size, sha256: digest, detections, coverage }) => {
                let sha256 = digest.map(hex::encode).unwrap_or_default();
                // Autorisé : pas signalé, mais jamais inscrit comme sain dans le
                // cache, car l'autorisation peut être retirée.
                let allowed = !detections.is_empty() && !sha256.is_empty() && self.is_allowed(&sha256);
                if let Some(c) = &self.cache {
                    match (ident, digest) {
                        (Some(id), Some(h)) if detections.is_empty() && coverage.is_full() && id.size == size => c.insert_clean(path, id, h),
                        _ => c.forget(path),
                    }
                }
                ScanEvent::Scanned(FileReport { path: path.into(), size, sha256, detections: if allowed { vec![] } else { detections }, cached: false, coverage })
            }
            Err(error) => ScanEvent::Error { path: path.into(), error },
        }
    }

    /// Analyse un fichier ou un dossier (récursivement, sans suivre les liens
    /// symboliques) et appelle `on_event` pour chaque élément.
    pub fn scan_path(&self, root: &Path, on_event: impl FnMut(ScanEvent)) {
        self.scan_path_cancellable(root, &AtomicBool::new(false), on_event)
    }

    /// Comme [`Engine::scan_path`], mais s'arrête dès que `cancel` passe à `true`.
    pub fn scan_path_cancellable(&self, root: &Path, cancel: &AtomicBool, mut on_event: impl FnMut(ScanEvent)) {
        for entry in WalkDir::new(root).follow_links(false) {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            match entry {
                Ok(e) if e.file_type().is_dir() => {}
                Ok(e) => {
                    let ev = self.scan_file_cancellable(e.path(), cancel);
                    if !cancel.load(Ordering::Relaxed) {
                        on_event(ev);
                    }
                }
                Err(err) => on_event(ScanEvent::Error {
                    path: err.path().map(Path::to_path_buf).unwrap_or_else(|| root.into()),
                    error: err.to_string(),
                }),
            }
        }
    }
}

impl Engine {
    /// Analyse plusieurs cibles (dossiers ou fichiers) avec `threads` fils
    /// d'analyse en parallèle. Les éléments situés dans `excluded` sont sautés.
    /// `on_event` est appelé sur le fil de l'appelant (il peut donc faire une
    /// pause : les fils d'analyse attendent).
    pub fn scan_targets(
        &self,
        targets: &[PathBuf],
        excluded: &[PathBuf],
        threads: usize,
        cancel: &AtomicBool,
        mut on_event: impl FnMut(ScanEvent),
    ) {
        use std::sync::mpsc::sync_channel;
        use std::sync::Mutex;
        let threads = threads.clamp(1, 16);
        let (path_tx, path_rx) = sync_channel::<PathBuf>(512);
        let path_rx = Mutex::new(path_rx);
        let (ev_tx, ev_rx) = sync_channel::<ScanEvent>(512);
        std::thread::scope(|s| {
            // Parcours des dossiers.
            let walker_ev = ev_tx.clone();
            s.spawn(move || {
                let mut seen_files = std::collections::HashSet::new();
                for root in targets {
                    let walk = WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e| !targets::is_excluded(e.path(), excluded));
                    for entry in walk {
                        if cancel.load(Ordering::Relaxed) {
                            return;
                        }
                        let sent = match entry {
                            Ok(e) if e.file_type().is_dir() => true,
                            Ok(e) => {
                                // Un même fichier cité deux fois dans les cibles n'est analysé qu'une fois.
                                if e.depth() == 0 && !seen_files.insert(e.path().to_path_buf()) {
                                    continue;
                                }
                                path_tx.send(e.into_path()).is_ok()
                            }
                            Err(err) => walker_ev
                                .send(ScanEvent::Error {
                                    path: err.path().map(Path::to_path_buf).unwrap_or_else(|| root.clone()),
                                    error: err.to_string(),
                                })
                                .is_ok(),
                        };
                        if !sent {
                            return;
                        }
                    }
                }
            });
            // Fils d'analyse.
            for _ in 0..threads {
                let ev_tx = ev_tx.clone();
                let path_rx = &path_rx;
                s.spawn(move || loop {
                    let next = path_rx.lock().unwrap().recv();
                    let Ok(p) = next else { return };
                    if cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let ev = self.scan_file_cancellable(&p, cancel);
                    if cancel.load(Ordering::Relaxed) || ev_tx.send(ev).is_err() {
                        return;
                    }
                });
            }
            drop(ev_tx);
            for ev in ev_rx.iter() {
                on_event(ev);
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
            }
            // En cas d'arrêt : les fils d'analyse s'arrêtent dès que l'envoi échoue.
            drop(ev_rx);
            // Le parcours peut être bloqué sur un canal plein : on le vide jusqu'à sa fin.
            let rx = path_rx.lock().unwrap();
            while rx.recv().is_ok() {}
        });
    }
}

/// Résultat de `f`, ou `None` si elle a planté.
pub(crate) fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

/// Nombre de fils d'analyse conseillé : la moitié des cœurs (au moins 1, au plus 8),
/// pour laisser la machine utilisable pendant l'analyse.
pub fn default_threads() -> usize {
    std::thread::available_parallelism().map(|n| (n.get() / 2).clamp(1, 8)).unwrap_or(2)
}

/// Dossier de données : `%ProgramData%\Nguba` (ou `./nguba-data` hors Windows).
pub fn data_dir() -> PathBuf {
    match std::env::var_os("ProgramData") {
        Some(p) => PathBuf::from(p).join("Nguba"),
        None => PathBuf::from("nguba-data"),
    }
}

/// Empreinte d'un fichier, lu par morceaux : il peut faire plusieurs Go.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let (mut h, mut buf) = (Sha256::new(), vec![0u8; 1 << 20]);
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(hex::encode(h.finalize())),
            n => h.update(&buf[..n]),
        }
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Construit le fichier de test EICAR en mémoire, à partir de deux moitiés,
    /// pour que le code source ne contienne jamais la chaîne complète.
    pub fn eicar() -> Vec<u8> {
        let a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-";
        let b = "ANTIVIRUS-TEST-FILE!$H+H*";
        format!("{a}{b}").into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::eicar;
    use super::*;

    #[test]
    fn cached_rules_roundtrip() {
        let dir = std::env::temp_dir().join(format!("nguba-cache-test-{}", std::process::id()));
        let cache = dir.join("rules.cache");
        let a = Engine::load_cached(&dir, &cache).unwrap();
        assert!(cache.is_file());
        let b = Engine::load_cached(&dir, &cache).unwrap();
        assert_eq!(a.rule_count(), b.rule_count());
        let seen = b.scan_bytes(&fs::read(&cache).unwrap()).unwrap();
        assert!(seen.is_empty(), "Nguba prend son propre fichier pour un virus : {seen:?}");
        assert!(!b.scan_bytes(&a.rules.serialize().unwrap()).unwrap().is_empty(), "le contenu non compressé, lui, est bien reconnu");
        // Fichier abîmé : on recompile.
        fs::write(&cache, &fs::read(&cache).unwrap()[..5000]).unwrap();
        assert_eq!(Engine::load_cached(&dir, &cache).unwrap().rule_count(), a.rule_count());
        let eicar = concat!("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*");
        assert!(!b.scan_bytes(eicar.as_bytes()).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Activateur pirate : reconnu à deux de ses noms, jamais à un seul (un
    /// désinstalleur honnête peut en citer un), et classé comme outil.
    #[test]
    fn kms_activator_is_a_dubious_tool() {
        let engine = Engine::new().unwrap();
        let pe = |names: &[&str]| {
            let mut body = vec![0x90u8; 2048];
            for n in names {
                body.extend(n.encode_utf16().flat_map(u16::to_le_bytes));
                body.extend([0, 0]);
            }
            risk::synthetic_pe(b".text\0\0\0", &body, &[])
        };
        let hit = engine.scan_bytes(&pe(&["KMSELDI", "AutoPico"])).unwrap();
        assert_eq!(hit.len(), 1, "{hit:?}");
        assert!(hit[0].is_tool());
        assert!(engine.scan_bytes(&pe(&["AutoPico"])).unwrap().is_empty());
        assert!(engine.scan_bytes(b"KMSELDI AutoPico KMSpico").unwrap().is_empty(), "un texte n'est pas un programme");
    }

    #[test]
    fn parallel_scan_targets() {
        let engine = Engine::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("a");
        let skip = dir.path().join("exclu");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&skip).unwrap();
        for i in 0..300 {
            fs::write(sub.join(format!("f{i}.txt")), format!("fichier sain {i}")).unwrap();
        }
        let bad = sub.join("eicar.com");
        fs::write(&bad, eicar()).unwrap();
        fs::write(skip.join("eicar.com"), eicar()).unwrap();
        let cancel = AtomicBool::new(false);
        let (mut scanned, mut found) = (0, Vec::new());
        engine.scan_targets(&[dir.path().to_path_buf(), bad.clone()], std::slice::from_ref(&skip), 4, &cancel, |ev| {
            if let ScanEvent::Scanned(r) = ev {
                scanned += 1;
                if r.is_infected() {
                    found.push(r.path);
                }
            }
        });
        assert_eq!(scanned, 302, "301 fichiers du dossier + le fichier cité seul : {scanned}");
        assert_eq!(found.iter().filter(|p| **p == bad).count(), 2);
        assert!(!found.iter().any(|p| p.starts_with(&skip)));
        // Arrêt en cours de route : pas de blocage.
        let mut n = 0;
        engine.scan_targets(&[dir.path().to_path_buf()], &[], 4, &cancel, |_| {
            n += 1;
            if n == 5 {
                cancel.store(true, Ordering::Relaxed);
            }
        });
        assert!(n < 300);
    }

    #[test]
    fn verdict_cache_skips_unchanged_clean_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("cache").join("verdicts.cache");
        let files = dir.path().join("f");
        fs::create_dir_all(&files).unwrap();
        for i in 0..50 {
            fs::write(files.join(format!("{i}.txt")), format!("sain {i}")).unwrap();
        }
        let bad = files.join("eicar.com");
        fs::write(&bad, eicar()).unwrap();
        let run = |engine: &Engine| {
            let (mut cached, mut threats) = (0, 0);
            engine.scan_targets(std::slice::from_ref(&files), &[], 2, &AtomicBool::new(false), |ev| {
                if let ScanEvent::Scanned(r) = ev {
                    cached += r.cached as usize;
                    threats += r.is_infected() as usize;
                }
            });
            (cached, threats)
        };
        let mut e = Engine::new().unwrap();
        e.use_cache_file(&store);
        assert_eq!(run(&e), (0, 1));
        e.save_cache();
        // Nouvelle session : les 50 fichiers sains sont sautés, EICAR est relu.
        let mut e2 = Engine::new().unwrap();
        let c = e2.use_cache_file(&store);
        assert_eq!(run(&e2), (50, 1));
        assert_eq!(c.hits(), 50);
        // Un fichier sain remplacé par EICAR (même chemin) est relu et détecté.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(files.join("3.txt"), eicar()).unwrap();
        assert_eq!(run(&e2), (49, 2));
        // Règles personnelles en plus : autre empreinte, cache ignoré.
        let extra = dir.path().join("regles");
        fs::create_dir_all(&extra).unwrap();
        fs::write(extra.join("p.yar"), "rule P { strings: $a = \"sain 7\" condition: $a }").unwrap();
        let mut e3 = Engine::with_extra_rules(Some(&extra)).unwrap();
        assert_ne!(e3.fingerprint(), e2.fingerprint());
        e3.use_cache_file(&store);
        assert_eq!(run(&e3), (0, 3));
    }

    #[test]
    fn builtin_rules_compile() {
        let engine = Engine::new().unwrap();
        assert!(engine.rule_count() > 1000, "{}", engine.rule_count());
    }

    #[test]
    fn detects_eicar_in_memory() {
        let engine = Engine::new().unwrap();
        let d = engine.scan_bytes(&eicar()).unwrap();
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].rule, "EICAR_Test_File");
        assert_eq!(d[0].namespace, "nguba/eicar");
    }

    #[test]
    fn clean_data_is_clean() {
        let engine = Engine::new().unwrap();
        assert!(engine.scan_bytes(b"bonjour le monde").unwrap().is_empty());
        assert!(engine.scan_bytes(b"").unwrap().is_empty());
    }

    #[test]
    fn eicar_inside_big_file_is_not_flagged() {
        // Le standard EICAR exige que la chaîne soit au début d'un petit fichier.
        let engine = Engine::new().unwrap();
        let mut data = vec![b'A'; 10];
        data.extend(eicar());
        assert!(engine.scan_bytes(&data).unwrap().is_empty());
    }

    #[test]
    fn extra_rules_are_loaded() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("perso.yar"),
            r#"rule Marqueur { meta: description = "test" strings: $a = "NGUBA-MARQUEUR-TEST" condition: $a }"#,
        )
        .unwrap();
        let engine = Engine::with_extra_rules(Some(dir.path())).unwrap();
        let d = engine.scan_bytes(b"xx NGUBA-MARQUEUR-TEST xx").unwrap();
        assert_eq!(d[0].rule, "Marqueur");
        assert_eq!(d[0].namespace, "perso");
        assert_eq!(d[0].description.as_deref(), Some("test"));
    }

    #[test]
    fn bad_extra_rule_reports_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("casse.yar"), "rule {").unwrap();
        assert!(matches!(
            Engine::with_extra_rules(Some(dir.path())),
            Err(EngineError::Compile { .. })
        ));
    }

    #[test]
    fn scans_directory_and_reads_big_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sous")).unwrap();
        fs::write(dir.path().join("a.txt"), b"sain").unwrap();
        fs::write(dir.path().join("sous").join("b.bin"), vec![0u8; 300_000]).unwrap();
        let mut engine = Engine::new().unwrap();
        engine.set_max_file_size(1024);
        let (mut scanned, mut skipped) = (0, 0);
        engine.scan_path(dir.path(), |ev| match ev {
            ScanEvent::Scanned(r) => {
                assert!(!r.is_infected());
                scanned += 1
            }
            ScanEvent::Skipped { .. } => skipped += 1,
            ScanEvent::Error { path, error } => panic!("{path:?}: {error}"),
        });
        assert_eq!((scanned, skipped), (2, 0));
    }
}
