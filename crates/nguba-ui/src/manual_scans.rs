//! Historique des analyses lancées à la main depuis l'interface.
//!
//! Le journal du service ne contient que ses propres analyses (planifiées,
//! clés USB) : l'interface, sans droits d'administrateur, ne peut pas y écrire.
//! Elle garde donc les siennes dans le dossier de l'utilisateur, sous la même
//! forme (`scan_finished`), avec en plus les fichiers détectés.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Analyses gardées au plus.
const KEEP: usize = 500;
/// Fichiers détectés gardés par analyse, et règles citées par fichier.
const MAX_FILES: usize = 100;
const MAX_RULES: usize = 3;
const MAX_TARGETS: usize = 10;

fn path() -> PathBuf {
    nguba_net::user_dir().join("scans.jsonl")
}

/// Nombre de menaces et liste raccourcie des fichiers détectés.
fn summary(files: &[Value]) -> (usize, Vec<Value>) {
    // Une fausse alerte probable (signature valide) n'est pas comptée comme une menace.
    let threats = files.iter().filter(|f| f["held"] != "likely_false").count();
    let short = files
        .iter()
        .take(MAX_FILES)
        .map(|f| {
            let rules = f["rules"].as_array().map(|r| r.iter().take(MAX_RULES).cloned().collect::<Vec<_>>()).unwrap_or_default();
            json!({ "path": f["path"], "rules": rules, "quarantined": f["quarantine_id"].is_string(), "held": f["held"] })
        })
        .collect();
    (threats, short)
}

/// Une analyse terminée ou arrêtée, prête à être gardée.
pub fn entry(kind: Option<&str>, targets: &[String], sum: &crate::ScanSummary) -> Value {
    let files: Vec<Value> = sum.threats.iter().filter_map(|t| serde_json::to_value(t).ok()).collect();
    let (threats, short) = summary(&files);
    json!({
        "event": "scan_finished",
        "time": nguba_net::now_secs(),
        "kind": kind.filter(|k| matches!(*k, "quick" | "full")).unwrap_or("custom"),
        "reason": "lancée par vous",
        // Les cibles d'une analyse rapide ou complète sont toujours les mêmes.
        "targets": if matches!(kind, Some("quick" | "full")) { &[][..] } else { &targets[..targets.len().min(MAX_TARGETS)] },
        "scanned": sum.scanned,
        "threats": threats,
        "errors": sum.errors,
        "seconds": sum.seconds,
        "cancelled": sum.cancelled,
        "quick_checks": sum.quick_checks,
        "partial_reads": sum.partial_reads,
        "found": files.len(),
        "files": short,
    })
}

pub fn record(e: &Value) -> std::io::Result<()> {
    record_in(&path(), e)
}

/// Analyses gardées, les plus anciennes d'abord.
pub fn list() -> Vec<Value> {
    list_in(&path())
}

fn record_in(p: &Path, e: &Value) -> std::io::Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut all = list_in(p);
    all.push(e.clone());
    let text: String = all.iter().skip(all.len().saturating_sub(KEEP)).map(|v| format!("{v}\n")).collect();
    // Écrit à côté puis renommé : une coupure ne fait pas perdre l'historique.
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, p)
}

fn list_in(p: &Path) -> Vec<Value> {
    let Ok(b) = std::fs::read(p) else { return Vec::new() };
    String::from_utf8_lossy(&b).lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter(|v| v["event"] == "scan_finished").collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_scans_are_kept_and_bounded() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sous").join("scans.jsonl");
        assert!(list_in(&p).is_empty());
        for i in 0..KEEP + 5 {
            record_in(&p, &json!({"event":"scan_finished","time":i})).unwrap();
        }
        let l = list_in(&p);
        assert_eq!((l.len(), l[0]["time"].as_u64(), l[KEEP - 1]["time"].as_u64()), (KEEP, Some(5), Some(KEEP as u64 + 4)));
        // Une ligne abîmée ne cache pas les autres.
        std::fs::write(&p, "{coupé\n{\"event\":\"scan_finished\",\"time\":1}\n").unwrap();
        assert_eq!(list_in(&p).len(), 1);
    }

    #[test]
    fn entry_keeps_what_the_report_needs() {
        let sum = crate::ScanSummary { scanned: 12, quick_checks: 4, partial_reads: 1, online: 0, errors: 1, seconds: 3.5, cancelled: true, threats: vec![], cached: 0 };
        let t = [r"D:\Jeux".to_string()];
        let e = entry(None, &t, &sum);
        assert_eq!((e["kind"].as_str(), e["targets"][0].as_str(), e["threats"].as_u64(), e["cancelled"].as_bool()), (Some("custom"), Some(r"D:\Jeux"), Some(0), Some(true)));
        assert_eq!(entry(Some("full"), &t, &sum)["targets"], json!([]));
        assert_eq!(entry(Some("n'importe quoi"), &t, &sum)["kind"], "custom");
        let (n, short) = summary(&[
            json!({"path":"a.exe","rules":["1","2","3","4"],"sha256":"x","quarantine_id":"q1","error":null}),
            json!({"path":"b.dll","rules":["1"],"quarantine_id":null,"held":"likely_false"}),
        ]);
        assert_eq!(n, 1, "une fausse alerte probable ne compte pas");
        assert_eq!(short[0], json!({"path":"a.exe","rules":["1","2","3"],"quarantined":true,"held":null}));
        assert_eq!(short[1]["quarantined"], false);
    }
}
