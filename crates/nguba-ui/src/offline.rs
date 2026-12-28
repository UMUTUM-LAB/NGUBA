//! Vue « Analyse hors ligne » : Microsoft Defender hors ligne et clé USB de secours.

use crate::{admin_arg, background, data_dir, run_admin, update_base};
use nguba_offline::{defender, key};
use serde_json::{json, Value};

/// Ce que ce PC permet, et le résultat des dernières analyses hors ligne.
#[tauri::command]
pub async fn offline_overview() -> Result<Value, String> {
    background(|| {
        let state = nguba_offline::load_state(&data_dir());
        let facts = defender::facts();
        let (obstacle, outcome, bitlocker, age, error) = match &facts {
            Ok(f) => (defender::blocking(f), state.defender_started.map(|s| defender::outcome(s, f.boot)), f.bitlocker_on(), f.signature_age, None),
            Err(e) => (None, None, false, None, Some(e.clone())),
        };
        json!({
            "defender": { "obstacle": obstacle, "error": error, "bitlocker": bitlocker, "signature_age": age },
            "state": state,
            "outcome": outcome,
            "boot": key::boot(),
        })
    })
    .await
}

/// Lance l'analyse de Defender. En cas de succès, le PC redémarre.
#[tauri::command]
pub async fn offline_defender_start(suspend_bitlocker: bool) -> Result<String, String> {
    let mut a = vec!["hors-ligne".to_string(), "defender".into()];
    if suspend_bitlocker {
        a.push("--suspendre-bitlocker".into());
    }
    run_admin("nguba.exe", a).await
}

/// Clés USB branchées et version de la clé de secours publiée.
#[tauri::command]
pub async fn offline_key_disks() -> Result<Value, String> {
    background(|| key::disks().map(|l| json!(l.iter().map(|d| json!({"disk": d, "rescue": d.is_rescue(), "too_small": d.size < key::MIN_SIZE})).collect::<Vec<_>>()))).await?
}

#[tauri::command]
pub async fn offline_key_release() -> Result<key::Release, String> {
    background(|| key::latest(&update_base())).await?
}

/// `action` : `creer-cle` ou `vider-cle`. Efface la clé choisie.
#[tauri::command]
pub async fn offline_key_write(action: String, number: u32, size: u64, model: String) -> Result<String, String> {
    if !["creer-cle", "vider-cle"].contains(&action.as_str()) {
        return Err("Action invalide.".into());
    }
    let args = ["hors-ligne".to_string(), action, "--disque".into(), number.to_string(), "--taille".into(), size.to_string(), "--modele".into(), admin_arg(&model)?];
    run_admin("nguba.exe", args.into()).await
}

#[tauri::command]
pub async fn offline_key_progress() -> Result<key::Progress, String> {
    background(|| key::progress(&data_dir())).await
}

/// Redémarre sur le menu de Windows où l'on choisit la clé.
#[tauri::command]
pub async fn offline_key_reboot() -> Result<(), String> {
    background(key::reboot_menu).await?
}
