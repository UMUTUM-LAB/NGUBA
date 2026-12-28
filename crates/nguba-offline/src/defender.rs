//! Analyse hors ligne de Microsoft Defender (`Start-MpWDOScan`).
//!
//! Windows redémarre dans son environnement de récupération et Defender analyse
//! le disque avant que Windows, donc un virus, ne démarre. Microsoft précise
//! que rien ne se passe, sans message, quand une condition manque : elles sont
//! toutes contrôlées avant de lancer.
//! <https://learn.microsoft.com/defender-endpoint/microsoft-defender-offline>

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Ce que Windows dit de Defender et du disque.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Facts {
    /// `Normal`, `Passive`, `SxS Passive Mode`, `EDR Block Mode`, `Not running` ou vide.
    pub mode: String,
    pub enabled: bool,
    /// Âge des signatures de Defender, en jours.
    pub signature_age: Option<u32>,
    /// 1 = Windows 10 ou 11, 2 et 3 = Windows Server.
    pub product: u32,
    pub arch: String,
    pub build: u32,
    /// Démarrage de Windows (secondes depuis 1970).
    pub boot: u64,
    /// Protection BitLocker de C: vue par l'Explorateur (1 = active).
    pub bitlocker: u32,
    /// Antivirus déclarés auprès de Windows.
    pub antivirus: Vec<String>,
    /// Environnement de récupération actif ? `None` : lisible seulement en administrateur.
    pub winre: Option<bool>,
}

impl Facts {
    pub fn bitlocker_on(&self) -> bool {
        self.bitlocker == 1
    }
}

/// Raison pour laquelle l'analyse ne peut pas être lancée.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Obstacle {
    pub id: &'static str,
    pub title: String,
    pub advice: String,
}

fn obstacle(id: &'static str, title: &str, advice: String) -> Option<Obstacle> {
    Some(Obstacle { id, title: title.into(), advice })
}

/// Premier obstacle définitif, s'il y en a un. L'environnement de récupération
/// n'en est pas un ici : [`start`] essaie de le réactiver.
pub fn blocking(f: &Facts) -> Option<Obstacle> {
    const KEY: &str = "La clé USB de secours de Nguba reste possible.";
    if f.product > 1 {
        return obstacle("server", "Windows Server ne propose pas cette analyse", KEY.into());
    }
    if f.arch.to_ascii_uppercase().contains("ARM") {
        return obstacle("arm", "Cette analyse n'existe pas sur les PC à processeur ARM", "Microsoft ne la propose pas sur ces PC, et la clé de secours de Nguba non plus pour l'instant.".into());
    }
    if f.build != 0 && f.build < 14393 {
        return obstacle("old", "Cette version de Windows est trop ancienne", format!("Il faut Windows 10 version 1607 ou plus récent. {KEY}"));
    }
    let passive = f.mode.to_ascii_lowercase().contains("passive") || f.mode.eq_ignore_ascii_case("EDR Block Mode");
    if passive || !f.enabled {
        let others: Vec<&str> = f.antivirus.iter().map(String::as_str).filter(|n| !n.to_ascii_lowercase().contains("defender") && !n.is_empty()).collect();
        return if others.is_empty() {
            obstacle("off", "Microsoft Defender est désactivé", format!("Réactivez-le dans « Sécurité Windows », « Protection contre les virus et menaces ». S'il refuse, un virus l'a peut-être bloqué. {KEY}"))
        } else {
            obstacle("other_av", "Un autre antivirus remplace Microsoft Defender", format!("{} est l'antivirus principal, et Defender est en retrait. {KEY}", others.join(", ")))
        };
    }
    None
}

/// Une menace signalée par Defender depuis le lancement.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Found {
    pub name: String,
    pub time: u64,
    pub resources: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Outcome {
    /// Le PC a redémarré depuis le lancement.
    pub restarted: bool,
    /// Le journal de l'analyse hors ligne a été écrit depuis le lancement.
    pub ran: bool,
    pub found: Vec<Found>,
}

const FACTS_PS: &str = r#"$ErrorActionPreference='SilentlyContinue'
$m=Get-MpComputerStatus
$o=Get-CimInstance Win32_OperatingSystem
$b=(New-Object -ComObject Shell.Application).NameSpace("$env:SystemDrive\").Self.ExtendedProperty('System.Volume.BitLockerProtection')
$a=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct|ForEach-Object{[string]$_.displayName})
$age=$null;if($m){$age=[int][Math]::Min([double]$m.AntivirusSignatureAge,9999)}
ConvertTo-Json -Compress -InputObject @{mode=[string]$m.AMRunningMode;enabled=[bool]$m.AntivirusEnabled;signature_age=$age;product=[int]$o.ProductType;arch=[string]$o.OSArchitecture;build=[int]$o.BuildNumber;boot=([DateTimeOffset]$o.LastBootUpTime).ToUnixTimeSeconds();bitlocker=[int]$b;antivirus=$a}
exit 0"#;

pub fn facts() -> Result<Facts, String> {
    let out = crate::powershell(FACTS_PS)?;
    let mut f: Facts = serde_json::from_str(&out).map_err(|e| format!("état de Defender illisible : {e}"))?;
    f.winre = winre_enabled();
    Ok(f)
}

/// `ReAgent.xml` est le fichier que `reagentc` lit et écrit : contrairement à
/// l'affichage de `reagentc /info`, il ne dépend pas de la langue de Windows.
pub fn parse_reagent(xml: &str) -> Option<bool> {
    let rest = &xml[xml.find("<InstallState")?..];
    let tag = &rest[..rest.find('>')?];
    let v = tag.split("state=\"").nth(1)?.split('"').next()?;
    Some(v == "1")
}

fn winre_enabled() -> Option<bool> {
    let root = std::env::var_os("SystemRoot")?;
    let xml = std::fs::read(Path::new(&root).join(r"System32\Recovery\ReAgent.xml")).ok()?;
    parse_reagent(&String::from_utf8_lossy(&xml))
}

/// Résultat depuis `started`, à lire après le retour dans Windows.
pub fn outcome(started: u64, boot: u64) -> Outcome {
    let restarted = boot > started;
    if !restarted {
        return Outcome::default();
    }
    let ps = format!(
        r#"$ErrorActionPreference='SilentlyContinue'
$s=[DateTimeOffset]::FromUnixTimeSeconds({started}).LocalDateTime
$l=Get-Item "$env:SystemRoot\Microsoft Antimalware\Support\msssWrapper.log"
$t=@(Get-MpThreatDetection|Where-Object{{$_.InitialDetectionTime -ge $s}}|Select-Object -First 50|ForEach-Object{{$n=(Get-MpThreat -ThreatID $_.ThreatID).ThreatName;@{{name=[string]$n;time=([DateTimeOffset]$_.InitialDetectionTime).ToUnixTimeSeconds();resources=@($_.Resources|ForEach-Object{{[string]$_}})}}}})
ConvertTo-Json -Compress -Depth 4 -InputObject @{{ran=[bool]($l -and $l.LastWriteTime -ge $s);found=$t}}
exit 0"#
    );
    let mut o: Outcome = crate::powershell(&ps).ok().and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
    o.restarted = true;
    for f in &mut o.found {
        for r in &mut f.resources {
            // « file:_C:\… » : seul le chemin parle à l'utilisateur.
            if let Some((_, p)) = r.split_once(":_") {
                *r = p.to_string();
            }
        }
    }
    o
}

/// Contrôle tout puis lance l'analyse : le PC redémarre aussitôt.
/// À appeler en administrateur.
#[cfg(windows)]
pub fn start(data_dir: &Path, suspend_bitlocker: bool) -> Result<String, String> {
    let mut f = facts()?;
    if let Some(o) = blocking(&f) {
        return Err(format!("{}. {}", o.title, o.advice));
    }
    let run = |tool: &str, args: &[&str]| -> Result<(), String> {
        let o = crate::system_tool(tool).args(args).output().map_err(|e| format!("{tool} : {e}"))?;
        if o.status.success() { Ok(()) } else { Err(format!("{tool} a échoué (code {})", o.status.code().unwrap_or(-1))) }
    };
    if f.winre != Some(true) {
        let _ = run("reagentc.exe", &["/enable"]);
        f.winre = winre_enabled();
        if f.winre != Some(true) {
            return Err("L'environnement de récupération de Windows est désactivé et n'a pas pu être réactivé : l'analyse ne démarrerait pas. Utilisez la clé USB de secours de Nguba.".into());
        }
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let suspended = suspend_bitlocker && f.bitlocker_on();
    if suspended {
        // La protection revient seule après deux démarrages de Windows.
        run("manage-bde.exe", &["-protectors", "-disable", &drive, "-RebootCount", "2"])
            .map_err(|e| format!("BitLocker n'a pas pu être mis en pause : {e}. Rien n'a été lancé."))?;
    }
    let before = crate::load_state(data_dir);
    let launched = crate::save_state(data_dir, &crate::State { defender_started: Some(crate::now()), ..before.clone() })
        .and_then(|_| crate::powershell("$ErrorActionPreference='Stop';Start-MpWDOScan").map(|_| ()));
    if let Err(e) = launched {
        let _ = crate::save_state(data_dir, &before);
        if suspended {
            let _ = run("manage-bde.exe", &["-protectors", "-enable", &drive]);
        }
        return Err(format!("Microsoft Defender a refusé de lancer l'analyse : {e}"));
    }
    Ok("L'analyse hors ligne est lancée : le PC redémarre. Elle dure environ 15 minutes, puis Windows revient tout seul.".into())
}

#[cfg(not(windows))]
pub fn start(_data_dir: &Path, _suspend_bitlocker: bool) -> Result<String, String> {
    Err("Disponible uniquement sous Windows.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Facts {
        Facts { mode: "Normal".into(), enabled: true, product: 1, arch: "64 bits".into(), build: 26100, antivirus: vec!["Windows Defender".into()], ..Default::default() }
    }

    #[test]
    fn normal_pc_is_accepted() {
        assert_eq!(blocking(&good()), None);
        // Anciennes versions de Defender : le mode n'est pas indiqué.
        assert_eq!(blocking(&Facts { mode: String::new(), ..good() }), None);
    }

    #[test]
    fn unsupported_cases_are_explained() {
        let id = |f: Facts| blocking(&f).map(|o| o.id);
        assert_eq!(id(Facts { product: 3, ..good() }), Some("server"));
        assert_eq!(id(Facts { arch: "Processeur ARM 64 bits".into(), ..good() }), Some("arm"));
        assert_eq!(id(Facts { build: 10586, ..good() }), Some("old"));
        assert_eq!(id(Facts { enabled: false, mode: "Not running".into(), ..good() }), Some("off"));
        let f = Facts { mode: "SxS Passive Mode".into(), antivirus: vec!["Windows Defender".into(), "Avast Antivirus".into()], ..good() };
        let o = blocking(&f).unwrap();
        assert_eq!(o.id, "other_av");
        assert!(o.advice.contains("Avast"), "{}", o.advice);
    }

    #[test]
    fn reagent_state() {
        assert_eq!(parse_reagent(r#"<WindowsRE version="2.0"><InstallState state="1"/><OsInstallAvailable state="0"/></WindowsRE>"#), Some(true));
        assert_eq!(parse_reagent(r#"<WindowsRE version="2.0"><InstallState state="0"/></WindowsRE>"#), Some(false));
        assert_eq!(parse_reagent("<WindowsRE/>"), None);
        assert_eq!(parse_reagent("<InstallState"), None);
    }

    #[test]
    fn not_restarted_yet() {
        assert_eq!(outcome(100, 50), Outcome::default());
    }
}
