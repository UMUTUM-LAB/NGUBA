//! Envoi facultatif des activités : accord, aperçu et envoi hebdomadaire.
//! Le contenu du rapport est décidé dans le crate `nguba-activity`.

use crate::background::{settings_path, UiSettings};
use crate::{background, lower_thread_priority, read_events};
use nguba_activity::{Context, Report, CONTENT_VERSION, RECEIVER};
use nguba_monitor::config::data_dir;
use nguba_net::now_secs;
use serde::Serialize;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter};

const EVENTS: &[&str] = &[
    "threat", "behavior", "self_protection", "exploit_behavior", "risky_file", "files_restored", "script_threat", "decoy_touched", "logon_attack",
    "exfiltration_suspected", "scan_finished", "update_failed",
];
const CHECK_EVERY: Duration = Duration::from_secs(600);
/// Après un échec (pas d'Internet, serveur en panne).
const RETRY_AFTER: u64 = 6 * 3600;

/// Les réglages sont lus, modifiés puis réécrits : jamais deux à la fois.
pub static SETTINGS: Mutex<()> = Mutex::new(());

/// L'accord ne vaut que pour le contenu que l'utilisateur a vu.
fn accepted() -> bool {
    UiSettings::load(&settings_path()).activity_consent == CONTENT_VERSION
}

fn set_consent(version: u32) -> Result<(), String> {
    let _one = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
    let mut s = UiSettings::load(&settings_path());
    s.activity_consent = version;
    s.save(&settings_path()).map_err(|e| e.to_string())
}

#[cfg(windows)]
fn windows_version() -> String {
    use nguba_privacy::reg::{Key, HKEY_LOCAL_MACHINE};
    let Some(k) = Key::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") else { return String::new() };
    let num = |n: &str| k.value(n).and_then(|v| v.qword()).unwrap_or(0);
    let build = k.value("CurrentBuildNumber").and_then(|v| v.string()).unwrap_or_default();
    format!("{}.{}.{build}.{}", num("CurrentMajorVersionNumber"), num("CurrentMinorVersionNumber"), num("UBR"))
}
#[cfg(not(windows))]
fn windows_version() -> String {
    String::new()
}

fn build(since: u64) -> Report {
    let data = data_dir();
    let env = |n: &str| std::env::var(n).unwrap_or_default();
    let profile = env("USERPROFILE");
    let ctx = Context {
        nguba: env!("CARGO_PKG_VERSION").into(),
        windows: windows_version(),
        rules_version: nguba_engine::bundle::best(&data).version,
        protection: crate::elevate::service_state() == "running",
        // Le dossier du profil ne porte pas toujours le nom du compte.
        personal: vec![env("USERNAME"), env("COMPUTERNAME"), env("USERDOMAIN"), profile.rsplit('\\').next().unwrap_or("").into()],
    };
    nguba_activity::build(&ctx, &read_events(EVENTS, usize::MAX), &nguba_engine::allow::list(&data), &crate::intel::findings(), since, now_secs())
}

#[derive(Serialize)]
pub struct Overview {
    /// L'adresse de réception existe : sinon la carte n'est pas affichée.
    open: bool,
    enabled: bool,
    last_sent: Option<u64>,
    last_report: Option<Report>,
    next: u64,
}

#[tauri::command]
pub async fn activity_overview() -> Result<Overview, String> {
    background(|| {
        let dir = nguba_net::user_dir();
        let (last_sent, last_report) = nguba_activity::last_sent(&dir).unzip();
        Overview { open: RECEIVER.is_some(), enabled: accepted(), last_sent, last_report, next: nguba_activity::next_due(&dir) }
    })
    .await
}

/// Le rapport exact qui partira si l'utilisateur accepte.
#[tauri::command]
pub async fn activity_preview() -> Result<Report, String> {
    background(|| nguba_activity::preview(&nguba_net::user_dir(), now_secs(), build)).await?
}

/// Donne ou retire l'accord. Retirer l'accord efface ce qui attendait.
#[tauri::command]
pub async fn activity_set(enabled: bool) -> Result<(), String> {
    background(move || {
        set_consent(if enabled { CONTENT_VERSION } else { 0 })?;
        if enabled { Ok(()) } else { nguba_activity::discard(&nguba_net::user_dir(), now_secs()) }
    })
    .await?
}

#[tauri::command]
pub async fn activity_send() -> Result<(), String> {
    background(send).await?
}

fn send() -> Result<(), String> {
    let url = RECEIVER.ok_or("L'envoi des activités n'est pas encore ouvert.")?;
    nguba_activity::send_now(&nguba_net::user_dir(), url, now_secs(), accepted, build)
}

/// Une fois par semaine, si l'utilisateur a donné son accord.
pub fn start(app: AppHandle) {
    if RECEIVER.is_none() {
        return;
    }
    std::thread::spawn(move || {
        lower_thread_priority();
        let mut retry = 0;
        loop {
            std::thread::sleep(CHECK_EVERY);
            let now = now_secs();
            if now < retry || !accepted() || now < nguba_activity::next_due(&nguba_net::user_dir()) {
                continue;
            }
            match send() {
                Ok(()) => {
                    let _ = app.emit("activity-sent", ());
                }
                Err(_) => retry = now + RETRY_AFTER,
            }
        }
    });
}
