//! Analyse hors ligne : examiner le disque pendant que Windows est arrêté.
//!
//! Un programme malveillant qui a tous les droits peut se cacher ou bloquer un
//! antivirus tant que Windows tourne. Deux moyens de l'en empêcher :
//!
//! - [`defender`] lance l'analyse hors ligne de Microsoft Defender ;
//! - [`key`] prépare la clé USB de secours de Nguba, qui démarre le PC sans
//!   Windows et analyse le disque avec notre moteur (programme `nguba-secours`).

pub mod defender;
pub mod key;

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Dernière analyse hors ligne, écrite dans le dossier de données de Nguba.
pub const STATE_FILE: &str = "offline-scan.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct State {
    /// Lancement de l'analyse de Defender (secondes depuis 1970).
    pub defender_started: Option<u64>,
    /// Dernière analyse faite par la clé de secours.
    pub key_scan: Option<KeyScan>,
}

/// Bilan laissé sur le PC par la clé de secours.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct KeyScan {
    pub finished: u64,
    pub version: String,
    pub complete: bool,
    pub scanned: u64,
    pub errors: u64,
    pub threats: u64,
    pub quarantined: u64,
    pub seconds: u64,
}

pub fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_FILE)
}

pub fn load_state(data_dir: &Path) -> State {
    std::fs::read(state_path(data_dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_state(data_dir: &Path, s: &State) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(s).map_err(|e| e.to_string())?;
    nguba_engine::safefs::write_verified(&state_path(data_dir), &bytes, true).map_err(|e| format!("{STATE_FILE} : {e}"))
}

#[cfg(windows)]
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Programme de System32, par son chemin complet : jamais celui qu'un autre
/// dossier du PATH proposerait à sa place.
#[cfg(windows)]
pub(crate) fn system_tool(rel: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let mut c = std::process::Command::new(root.join("System32").join(rel));
    c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    c.stdin(std::process::Stdio::null());
    c
}

/// Exécute un script PowerShell fixe et renvoie sa sortie.
#[cfg(windows)]
pub(crate) fn powershell(script: &str) -> Result<String, String> {
    const HEAD: &str = "$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=New-Object Text.UTF8Encoding $false;";
    let o = system_tool(r"WindowsPowerShell\v1.0\powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &format!("{HEAD}{script}")])
        .output()
        .map_err(|e| format!("PowerShell : {e}"))?;
    let out = String::from_utf8_lossy(&o.stdout).trim().trim_start_matches('\u{feff}').to_string();
    if o.status.success() {
        return Ok(out);
    }
    let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
    Err(if err.is_empty() { out } else { err })
}

#[cfg(not(windows))]
pub(crate) fn powershell(_script: &str) -> Result<String, String> {
    Err("Disponible uniquement sous Windows.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trip() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load_state(d.path()), State::default());
        let s = State { defender_started: Some(12), key_scan: Some(KeyScan { scanned: 3, ..Default::default() }) };
        save_state(d.path(), &s).unwrap();
        assert_eq!(load_state(d.path()), s);
        std::fs::write(state_path(d.path()), "{ illisible").unwrap();
        assert_eq!(load_state(d.path()), State::default());
    }
}
