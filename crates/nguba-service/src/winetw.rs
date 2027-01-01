//! Attribution des écritures de fichiers aux processus, via ETW
//! (fournisseur Microsoft-Windows-Kernel-File), et réaction : arrêt du
//! processus fautif.
//!
//! ETW nous dit « le processus 1234 a écrit dans l'objet fichier 0xffff... ».
//! On mémorise le nom de chaque objet fichier à son ouverture (événement
//! Create), puis on associe chaque écriture/renommage/suppression à un chemin.
//! La surveillance des dossiers interroge ensuite cette table.

use nguba_behavior::place::{is_windows_component, runs_foreign_code};
use nguba_monitor::{Attributor, Responder};
use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use ferrisetw::EventRecord;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const KERNEL_FILE: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
const EV_CREATE: u16 = 12;
const EV_CLEANUP: u16 = 13;
const EV_CLOSE: u16 = 14;
const EV_WRITE: u16 = 16;
const EV_SETINFO: u16 = 17;
const EV_DELETE_PATH: u16 = 26;
const EV_RENAME_PATH: u16 = 27;
const EV_CREATE_NEW: u16 = 30;

#[derive(Default)]
struct State {
    /// objet fichier -> (pid, chemin)
    objects: HashMap<usize, (u32, String)>,
    /// chemin (minuscules) -> (pid, instant de la dernière écriture)
    writers: HashMap<String, (u32, Instant)>,
    last_gc: Option<Instant>,
}

pub struct EtwAttribution {
    state: Arc<Mutex<State>>,
    _trace: UserTrace,
    devices: Vec<(String, String)>,
}

/// Table « \Device\HarddiskVolume3 » -> « C: ».
pub(crate) fn device_map() -> Vec<(String, String)> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive: Vec<u16> = format!("{}:", letter as char).encode_utf16().chain(Some(0)).collect();
        let mut buf = vec![0u16; 1024];
        // SAFETY: tampons valides et de taille correcte.
        let n = unsafe { QueryDosDeviceW(drive.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n > 0 {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
            let dev = String::from_utf16_lossy(&buf[..end]);
            out.push((dev.to_lowercase(), format!("{}:", letter as char)));
        }
    }
    out
}

pub(crate) fn to_dos(devices: &[(String, String)], p: &str) -> Option<String> {
    let lower = p.to_lowercase();
    for (dev, drive) in devices {
        if let Some(rest) = lower.strip_prefix(dev.as_str()) {
            if rest.is_empty() || rest.starts_with('\\') {
                return Some(format!("{drive}{}", &p[dev.len()..]));
            }
        }
    }
    if p.len() > 2 && p.as_bytes()[1] == b':' {
        return Some(p.to_string());
    }
    None
}

const SESSION: &str = "Nguba-KernelFile";

/// Fichiers pièges surveillés (chemins DOS en minuscules) et file d'envoi
/// des ouvertures (pid, chemin) vers le bouclier.
type DecoyWatch = (std::sync::RwLock<std::collections::HashSet<String>>, Mutex<Option<std::sync::mpsc::Sender<(u32, String)>>>);
static DECOYS: std::sync::OnceLock<DecoyWatch> = std::sync::OnceLock::new();

fn decoy_watch() -> &'static DecoyWatch {
    DECOYS.get_or_init(|| (Default::default(), Mutex::new(None)))
}

/// Remplace la liste des fichiers pièges surveillés.
pub fn set_decoy_watch(paths: Vec<String>, tx: std::sync::mpsc::Sender<(u32, String)>) {
    let w = decoy_watch();
    *w.0.write().unwrap() = paths.into_iter().map(|p| p.to_lowercase()).collect();
    *w.1.lock().unwrap() = Some(tx);
}

fn decoy_check(pid: u32, dos: &str) {
    let w = decoy_watch();
    let set = w.0.read().unwrap();
    if set.is_empty() {
        return;
    }
    let l = dos.to_lowercase();
    if set.contains(&l) {
        drop(set);
        if let Some(tx) = w.1.lock().unwrap().as_ref() {
            let _ = tx.send((pid, dos.to_string()));
        }
    }
}

/// Arrête une session ETW restée ouverte (service arrêté brutalement...).
pub fn stop_session() {
    let _ = ferrisetw::trace::stop_trace_by_name(SESSION);
}

impl EtwAttribution {
    pub fn start() -> Result<Self, String> {
        stop_session();
        let state = Arc::new(Mutex::new(State::default()));
        let devices = device_map();
        let st = state.clone();
        let devs = devices.clone();
        let own = std::process::id();
        let cb = move |record: &EventRecord, locator: &SchemaLocator| {
            let pid = record.process_id();
            if pid == own || pid <= 4 {
                return;
            }
            let id = record.event_id();
            if !matches!(id, EV_CREATE | EV_CREATE_NEW | EV_WRITE | EV_SETINFO | EV_DELETE_PATH | EV_RENAME_PATH | EV_CLOSE | EV_CLEANUP) {
                return;
            }
            let Ok(schema) = locator.event_schema(record) else { return };
            let parser = Parser::create(record, &schema);
            let obj = parser.try_parse::<Pointer>("FileObject").map(|p| *p).ok();
            let mut s = st.lock().unwrap();
            let now = Instant::now();
            match id {
                EV_CREATE | EV_CREATE_NEW => {
                    if let (Some(o), Ok(name)) = (obj, parser.try_parse::<String>("FileName")) {
                        if let Some(dos) = to_dos(&devs, &name) {
                            decoy_check(pid, &dos);
                            s.objects.insert(o, (pid, dos));
                            if id == EV_CREATE_NEW {
                                let key = s.objects[&o].1.to_lowercase();
                                s.writers.insert(key, (pid, now));
                            }
                        }
                    }
                }
                EV_WRITE | EV_SETINFO => {
                    if let Some(path) = obj.and_then(|o| s.objects.get(&o)).map(|(_, p)| p.to_lowercase()) {
                        s.writers.insert(path, (pid, now));
                    }
                }
                EV_RENAME_PATH | EV_DELETE_PATH => {
                    if let Ok(name) = parser.try_parse::<String>("FilePath") {
                        if let Some(dos) = to_dos(&devs, &name) {
                            s.writers.insert(dos.to_lowercase(), (pid, now));
                        }
                    }
                    if let Some(path) = obj.and_then(|o| s.objects.get(&o)).map(|(_, p)| p.to_lowercase()) {
                        s.writers.insert(path, (pid, now));
                    }
                }
                EV_CLOSE => {
                    if let Some(o) = obj {
                        s.objects.remove(&o);
                    }
                }
                _ => {}
            }
            // Ménage régulier pour ne pas grossir indéfiniment.
            if s.last_gc.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
                s.writers.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(60));
                if s.objects.len() > 200_000 {
                    s.objects.clear();
                }
                s.last_gc = Some(now);
            }
        };
        // Tous les mots-clés sauf la lecture (0x100), trop bavarde.
        let provider = Provider::by_guid(KERNEL_FILE).any(0xFFFF_FFFF_FFFF_FEFF).add_callback(cb).build();
        let trace = UserTrace::new()
            .named(String::from(SESSION))
            .enable(provider)
            .start_and_process()
            .map_err(|e| format!("ETW indisponible : {e:?}"))?;
        Ok(Self { state, _trace: trace, devices })
    }

    /// Fonction d'attribution utilisable par la surveillance des dossiers.
    pub fn attributor(self: &Arc<Self>) -> Attributor {
        let me = self.clone();
        Arc::new(move |path: &Path| {
            let key = path.to_string_lossy().to_lowercase();
            let (pid, t) = me.state.lock().unwrap().writers.get(&key).copied()?;
            (t.elapsed() < Duration::from_secs(15)).then(|| (pid, process_image(pid)))
        })
    }

    #[allow(dead_code)]
    pub fn devices(&self) -> &[(String, String)] {
        &self.devices
    }
}

pub use nguba_privacy::processes::{kill_image, process_image};

fn is_protected(pid: u32, image: Option<&Path>) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return true;
    }
    let Some(img) = image else { return true }; // inconnu : on ne tue pas à l'aveugle
    // PowerShell ou rundll32 n'agissent que pour un autre : un script qui chiffre
    // les documents doit être arrêté comme n'importe quel programme.
    let img = img.to_string_lossy();
    is_windows_component(&img) && !runs_foreign_code(&img)
}

/// Réaction à un blocage : arrêt du processus, puis quarantaine de son exécutable.
pub fn responder(quarantine: Option<nguba_engine::quarantine::Quarantine>) -> Responder {
    let q = quarantine.map(Arc::new);
    Arc::new(move |v: &nguba_behavior::Verdict| {
        let mut actions = Vec::new();
        let nguba_behavior::Actor::Process { pid } = v.actor else {
            actions.push("processus inconnu : alerte seulement".into());
            return actions;
        };
        let image = v.image.clone().or_else(|| process_image(pid));
        if is_protected(pid, image.as_deref()) {
            actions.push(format!("processus {pid} protégé (Windows) : non arrêté"));
            return actions;
        }
        if image.as_deref().is_some_and(|i| nguba_engine::allow::contains_file(&nguba_engine::data_dir(), i)) {
            actions.push(nguba_monitor::ALLOWED_ACTION.into());
            return actions;
        }
        let name = image.as_ref().map(|i| i.to_string_lossy().into_owned()).unwrap_or_default();
        match kill_image(pid, &name) {
            Ok(()) => actions.push(nguba_monitor::killed_action(pid)),
            Err(e) => actions.push(format!("arrêt du processus {pid} impossible : {e}")),
        }
        if is_windows_component(&name) {
            return actions; // l'interpréteur de Windows reste en place, seul son travail est arrêté
        }
        if let (Some(q), Some(img)) = (&q, &image) {
            let det = nguba_engine::Detection {
                rule: "Comportement.Rançongiciel".into(),
                namespace: "behavior".into(),
                description: Some(v.reasons.join(" ; ")),
                author: None,
            };
            // L'exécutable peut rester verrouillé un court instant après l'arrêt.
            let mut res = q.add(img, std::slice::from_ref(&det));
            for _ in 0..10 {
                if res.is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
                res = q.add(img, std::slice::from_ref(&det));
            }
            match res {
                Ok(e) => actions.push(format!("exécutable mis en quarantaine (id {})", e.id)),
                Err(e) => actions.push(format!("quarantaine de l'exécutable impossible : {e}")),
            }
        }
        actions
    })
}
