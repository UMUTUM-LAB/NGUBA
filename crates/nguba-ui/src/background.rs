//! Fonctionnement en arrière-plan de l'interface : réglages personnels,
//! icône près de l'horloge, lancement avec Windows et notifications.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Réglages propres à l'utilisateur (%LOCALAPPDATA%\Nguba\ui-settings.json).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct UiSettings {
    /// Notifications Windows (menaces, nouvel appareil, fuite…).
    pub notifications: bool,
    /// Notifier aussi chaque programme qui se connecte à Internet pour la première fois.
    pub notify_new_programs: bool,
    /// Fermer la fenêtre la cache : NGUBA reste près de l'horloge.
    pub background: bool,
    /// Lancement à l'ouverture de session (réduit près de l'horloge).
    pub autostart: bool,
    /// Assistant de premier lancement terminé.
    pub first_run_done: bool,
    /// Envoi des activités : version du contenu acceptée par l'utilisateur (0 : refusé, par défaut).
    pub activity_consent: u32,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self { notifications: true, notify_new_programs: false, background: true, autostart: true, first_run_done: false, activity_consent: 0 }
    }
}

pub fn settings_path() -> PathBuf {
    nguba_net::user_dir().join("ui-settings.json")
}

impl UiSettings {
    pub fn load(path: &Path) -> Self {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        // Jamais de fichier à moitié écrit : il serait lu comme « réglages d'origine ».
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).unwrap_or_default())?;
        std::fs::rename(&tmp, path)
    }
}

fn file_name(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

fn mb(bytes: u64) -> String {
    format!("{:.1} Mo", bytes as f64 / 1_048_576.0)
}

/// Les trois premiers noms, puis le nombre des autres.
fn short_list(names: &[&str]) -> String {
    const MAX: usize = 3;
    let head = names.iter().take(MAX).copied().collect::<Vec<_>>().join(", ");
    if names.len() > MAX { format!("{head} et {} de plus", names.len() - MAX) } else { head }
}

/// Titre et texte de la notification d'un événement du journal du service (`None` : pas de notification).
pub fn toast_for(ev: &Value, s: &UiSettings) -> Option<(String, String)> {
    if !s.notifications {
        return None;
    }
    let st = |k: &str| ev.get(k).and_then(Value::as_str).unwrap_or("");
    match st("event") {
        // Signature valide et règle imprécise : dans le journal, sans déranger.
        "threat" if st("held") == "likely_false" => None,
        "threat" => {
            let rules: Vec<&str> = ev.get("detections")?.as_array()?.iter().filter_map(|d| d.get("rule")?.as_str()).collect();
            let done = if ev.get("quarantine_id").is_some_and(|q| !q.is_null()) { "Menace mise en quarantaine" } else if st("held") == "review" { "Outil à vérifier" } else { "Menace détectée" };
            Some((done.into(), format!("{} · {}", file_name(st("path")), short_list(&rules))))
        }
        "behavior" => {
            let who = ev.get("image").and_then(Value::as_str).map(file_name).unwrap_or("un programme");
            if st("level") == "block" {
                Some(("Rançongiciel bloqué".into(), format!("{who} chiffrait vos fichiers : il a été arrêté.")))
            } else if ev.get("actions").and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x == nguba_monitor::ALLOWED_ACTION)) {
                None // programme autorisé par l'utilisateur : visible dans le journal seulement
            } else {
                Some(("Comportement suspect".into(), format!("{who} modifie beaucoup de fichiers. Ouvrez le journal pour vérifier.")))
            }
        }
        // Un simple redémarrage de l'ordinateur (prévu) ne mérite pas de notification.
        "self_protection" if matches!(st("kind"), "recovered" | "service_killed" | "service_crashed" | "pc_unexpected" | "monitor_restarted" | "config_reset" | "taken_back") => {
            let title = ev.get("title").and_then(Value::as_str).unwrap_or("Tentative d'arrêt de la protection").to_string();
            let body = ev.get("detail").and_then(Value::as_str).unwrap_or("La protection a été arrêtée anormalement puis relancée automatiquement.");
            Some((title, body.chars().take(220).collect()))
        }
        "exfiltration_suspected" if st("severity") != "info" => {
            let sent = ev.get("sent").and_then(Value::as_u64).unwrap_or(0);
            Some(("Fuite de données possible".into(), format!("{} a envoyé {} sur Internet.", st("name"), mb(sent))))
        }
        "new_program_online" if s.notify_new_programs => {
            Some(("Nouveau programme sur Internet".into(), format!("{} se connecte pour la première fois ({}).", st("name"), st("remote"))))
        }
        "exploit_behavior" if st("severity") != "moyenne" => {
            let stopped = ev.get("actions").and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|t| t.contains("arrêté") && !t.contains("non arrêté"))));
            Some((
                format!("{}{}", st("title"), if stopped { " : bloqué" } else { "" }),
                format!("{} → {}", file_name(st("parent_image")), file_name(st("image"))),
            ))
        }
        "risky_file" if ev.get("review").and_then(Value::as_bool) == Some(true) => Some((
            "Programme à vérifier".into(),
            format!("{} ressemble beaucoup à des logiciels malveillants connus. Rien n'a été enlevé : ouvrez « Que faire ? » dans le journal.", file_name(st("path"))),
        )),
        "risky_file" => {
            let score = ev.get("score").and_then(Value::as_u64).unwrap_or(0);
            Some(("Programme inconnu à risque".into(), format!("{} · score de risque {score}/100. Ne l'ouvrez pas si vous n'êtes pas sûr de sa provenance.", file_name(st("path")))))
        }
        "script_threat" => {
            let score = ev.get("score").and_then(Value::as_u64).unwrap_or(0);
            let stopped = ev.get("actions").and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|s| s.contains("arrêté") && !s.contains("non arrêté"))));
            let who = if st("image").is_empty() { st("app").to_string() } else { file_name(st("image")).to_string() };
            Some((
                if stopped { "Script dangereux arrêté".into() } else { "Script suspect".into() },
                format!("{who} · score {score}/100. Consultez le journal pour le détail."),
            ))
        }
        "files_restored" => {
            let n = ev.get("restored").and_then(Value::as_u64).unwrap_or(0);
            (n > 0).then(|| ("Fichiers récupérés".into(), format!("{n} fichier(s) touché(s) par le rançongiciel ont été remis dans leur état d'origine.")))
        }
        "decoy_touched" => Some((st("title").into(), "Un programme fouille vos fichiers à la recherche de mots de passe. Ouvrez Bouclier IA pour voir quoi faire.".into())),
        "logon_attack" if st("severity") != "moyenne" => Some((st("title").into(), format!("Des mots de passe sont essayés en rafale depuis {}. Ouvrez Bouclier IA pour vérifier.", st("source")))),
        "scan_finished" => {
            let n = ev.get("threats").and_then(Value::as_u64).unwrap_or(0);
            (n > 0).then(|| ("Analyse automatique terminée".into(), format!("{n} menace(s) trouvée(s). Ouvrez le journal pour voir ce qui a été fait.")))
        }
        _ => None,
    }
}

/// Notifications affichées d'un coup : une attaque peut écrire des centaines de
/// lignes, et Windows les montrerait toutes, une par une, pendant des heures.
pub fn toasts(events: &[Value], s: &UiSettings) -> Vec<(String, String)> {
    const MAX: usize = 3;
    let mut all: Vec<_> = events.iter().filter_map(|e| toast_for(e, s)).collect();
    all.dedup();
    if all.len() > MAX + 1 {
        let more = all.len() - MAX;
        all.truncate(MAX);
        all.push((format!("{more} autres alertes"), "Ouvrez le journal de NGUBA pour les voir.".into()));
    }
    all
}

/// Lit la suite d'un fichier journal à partir de `offset` (gère la rotation).
pub fn read_new_lines(path: &Path, offset: &mut u64) -> Vec<Value> {
    let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut out = Vec::new();
    if len < *offset {
        // Journal renouvelé : la fin de l'ancien n'a pas encore été lue.
        out = read_from(&path.with_extension("old.jsonl"), offset);
        *offset = 0;
    }
    out.extend(read_from(path, offset));
    out
}

fn read_from(path: &Path, offset: &mut u64) -> Vec<Value> {
    use std::io::{Read, Seek, SeekFrom};
    const MAX: u64 = 4 * 1024 * 1024;
    let Ok(mut f) = std::fs::File::open(path) else { return Vec::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len < *offset {
        return Vec::new();
    }
    if len == *offset || f.seek(SeekFrom::Start(*offset)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = f.take((len - *offset).min(MAX)).read_to_end(&mut buf);
    // On ne consomme que des lignes complètes.
    let end = match buf.iter().rposition(|&b| b == b'\n') {
        Some(i) => i + 1,
        None if buf.len() as u64 == MAX => buf.len(), // ligne démesurée : sautée, sinon on resterait bloqué dessus
        None => 0,
    };
    *offset += end as u64;
    String::from_utf8_lossy(&buf[..end]).lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

#[cfg(windows)]
mod reg {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    fn w(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    /// Écrit (ou efface si `value` est `None`) une valeur texte sous HKCU.
    pub fn set(key: &str, name: &str, value: Option<&str>) -> bool {
        let mut h: HKEY = std::ptr::null_mut();
        // SAFETY : chaînes terminées par zéro, clé refermée.
        unsafe {
            if RegCreateKeyExW(HKEY_CURRENT_USER, w(key).as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, std::ptr::null(), &mut h, std::ptr::null_mut()) != 0 {
                return false;
            }
            let ok = match value {
                Some(v) => {
                    let data = w(v);
                    RegSetValueExW(h, w(name).as_ptr(), 0, REG_SZ, data.as_ptr() as *const u8, (data.len() * 2) as u32) == 0
                }
                None => {
                    let _ = RegDeleteValueW(h, w(name).as_ptr());
                    true
                }
            };
            RegCloseKey(h);
            ok
        }
    }
}

#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_NAME: &str = "NGUBA";

/// Lancement à l'ouverture de session (réduit près de l'horloge).
#[cfg(windows)]
pub fn set_autostart(on: bool) -> bool {
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    let cmd = format!("\"{exe}\" --background");
    reg::set(RUN_KEY, RUN_NAME, on.then_some(cmd.as_str()))
}
#[cfg(not(windows))]
pub fn set_autostart(_on: bool) -> bool {
    true
}

/// Retire le lancement automatique de l'ancienne version (CUBIC DEFENDER), qui
/// pointerait vers un programme renommé.
#[cfg(windows)]
pub fn remove_legacy_autostart() {
    reg::set(RUN_KEY, "CUBIC DEFENDER", None);
}
#[cfg(not(windows))]
pub fn remove_legacy_autostart() {}

/// Déclare l'application auprès de Windows pour ses notifications (version
/// portable : pas de raccourci d'installation).
#[cfg(windows)]
pub fn register_notifications(identifier: &str) {
    let icon = nguba_net::user_dir().join("nguba.png");
    if !icon.exists() {
        let _ = std::fs::create_dir_all(nguba_net::user_dir());
        let _ = std::fs::write(&icon, include_bytes!("../icons/icon.png"));
    }
    let key = format!(r"Software\Classes\AppUserModelId\{identifier}");
    reg::set(&key, "DisplayName", Some("NGUBA"));
    reg::set(&key, "IconUri", Some(&icon.display().to_string()));
}
#[cfg(not(windows))]
pub fn register_notifications(_identifier: &str) {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn toast_texts() {
        let s = UiSettings::default();
        let t = toast_for(&json!({"event":"threat","path":"C:\\Users\\a\\Downloads\\x.exe","detections":[{"rule":"EICAR"}],"quarantine_id":"1"}), &s).unwrap();
        assert_eq!(t.0, "Menace mise en quarantaine");
        assert!(t.1.starts_with("x.exe"));
        let held = |k: &str| toast_for(&json!({"event":"threat","path":"C:\\x.dll","detections":[{"rule":"R"}],"quarantine_id":null,"held":k}), &s);
        assert!(held("likely_false").is_none());
        assert_eq!(held("review").unwrap().0, "Outil à vérifier");
        assert!(toast_for(&json!({"event":"new_program_online","name":"a","remote":"b"}), &s).is_none(), "désactivé par défaut");
        assert!(toast_for(&json!({"event":"exfiltration_suspected","name":"a","sent":10485760,"severity":"high"}), &s).unwrap().1.contains("10.0 Mo"));
        assert!(toast_for(&json!({"event":"exfiltration_suspected","name":"OneDrive","sent":1,"severity":"info"}), &s).is_none());
        assert!(toast_for(&json!({"event":"scan_finished","threats":0}), &s).is_none());
        assert!(toast_for(&json!({"event":"exploit_behavior","severity":"moyenne","title":"x"}), &s).is_none());
        let t = toast_for(&json!({"event":"exploit_behavior","severity":"critique","title":"Document piégé","image":"C:\\W\\powershell.exe","parent_image":"C:\\O\\WINWORD.EXE","actions":["« powershell.exe » arrêté"]}), &s).unwrap();
        assert!(t.0.ends_with("bloqué") && t.1.contains("WINWORD.EXE"), "{t:?}");
        assert!(toast_for(&json!({"event":"files_restored","restored":3}), &s).unwrap().1.contains('3'));
        assert!(toast_for(&json!({"event":"self_protection","kind":"recovered"}), &s).is_some());
        let off = UiSettings { notifications: false, ..Default::default() };
        assert!(toast_for(&json!({"event":"self_protection","kind":"recovered"}), &off).is_none());
        // Redémarrage prévu de l'ordinateur : pas de notification ; écran bleu : notification expliquée.
        assert!(toast_for(&json!({"event":"self_protection","kind":"pc_restart","title":"Redémarrage par Windows Update"}), &s).is_none());
        let (t, _) = toast_for(&json!({"event":"self_protection","kind":"pc_unexpected","title":"Écran bleu (code 0xEF)","detail":"x"}), &s).unwrap();
        assert_eq!(t, "Écran bleu (code 0xEF)");
    }

    #[test]
    fn tail_reads_only_complete_new_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("events.jsonl");
        std::fs::write(&p, "{\"event\":\"a\"}\n{\"event\":\"b\"}\n{\"event\":").unwrap();
        let mut off = 0;
        assert_eq!(read_new_lines(&p, &mut off).len(), 2);
        assert!(read_new_lines(&p, &mut off).is_empty());
        std::fs::write(&p, "{\"event\":\"a\"}\n{\"event\":\"b\"}\n{\"event\":\"c\"}\n").unwrap();
        assert_eq!(read_new_lines(&p, &mut off)[0]["event"], "c");
        // Rotation : « d », écrit juste avant, ne doit pas être perdu.
        std::fs::write(p.with_extension("old.jsonl"), "{\"event\":\"a\"}\n{\"event\":\"b\"}\n{\"event\":\"c\"}\n{\"event\":\"d\"}\n").unwrap();
        std::fs::write(&p, "{\"event\":\"z\"}\n").unwrap();
        let v = read_new_lines(&p, &mut off);
        assert_eq!(v.iter().map(|e| e["event"].as_str().unwrap()).collect::<Vec<_>>(), ["d", "z"]);
    }

    #[test]
    fn many_alerts_make_few_toasts() {
        let ev = |i: usize| json!({"event":"threat","path":format!("C:\\x{i}.exe"),"detections":[{"rule":"R"}]});
        let evs: Vec<_> = (0..200).map(ev).collect();
        let t = toasts(&evs, &UiSettings::default());
        assert_eq!((t.len(), t[3].0.as_str()), (4, "197 autres alertes"));
        assert_eq!(toasts(&evs[..4], &UiSettings::default()).len(), 4);
    }
}
