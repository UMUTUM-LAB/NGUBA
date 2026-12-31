//! Bilan : fichier texte sur la clé, et journal de Nguba sur le PC.

use crate::scan::{Finding, Progress, Trust};
use nguba_offline::KeyScan;
use serde_json::json;

/// `2026-12-28 14:05` à partir de secondes depuis 1970, décalées de `shift`.
pub fn date(secs: u64, shift: i64) -> String {
    let t = secs as i64 + shift;
    let (days, s) = (t.div_euclid(86400), t.rem_euclid(86400));
    // Algorithme de Howard Hinnant (civil_from_days).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", s / 3600, s / 60 % 60)
}

pub fn state_of(f: &Finding) -> &'static str {
    match f.trust {
        _ if f.quarantine_id.is_some() => "mis en quarantaine",
        Trust::System => "laissé : composant de Windows, à réparer depuis Windows",
        Trust::NoLetter => "laissé : disque sans lettre dans Windows",
        Trust::Allowed => "laissé : autorisé par vous dans Nguba",
        _ if f.error.is_some() => "laissé : erreur",
        _ => "laissé en place",
    }
}

pub fn text(when: &str, s: &KeyScan, p: &Progress, disks: &[String], findings: &[Finding], notes: &[String]) -> String {
    let mut o = format!("NGUBA - Clé de secours {}\r\nAnalyse hors ligne du {when}\r\n\r\n", s.version);
    o += if s.complete { "Analyse terminée.\r\n" } else { "Analyse arrêtée avant la fin : le résultat est partiel.\r\n" };
    o += &format!("Fichiers analysés : {}\r\nDont gros fichiers contrôlés rapidement (vidéos, données) : {}\r\nDont fichiers très longs lus en partie : {}\r\nFichiers illisibles : {}\r\n", s.scanned, p.quick_checks, p.partial_reads, s.errors);
    o += &format!("Éléments trouvés : {}\r\nMis en quarantaine : {}\r\n\r\nDisques :\r\n", findings.len(), s.quarantined);
    for d in disks {
        o += &format!("  {d}\r\n");
    }
    for n in notes {
        o += &format!("\r\nÀ savoir : {n}\r\n");
    }
    for f in findings {
        o += &format!("\r\n{}\r\n  Motif : {}\r\n  État : {}\r\n  SHA-256 : {}\r\n", f.shown, f.reason(), state_of(f), f.sha256);
        if let Some(e) = &f.error {
            o += &format!("  Erreur : {e}\r\n");
        }
    }
    o
}

/// Lignes ajoutées au journal de Nguba (`events.jsonl`), au format du service.
pub fn events(now: u64, s: &KeyScan, findings: &[Finding]) -> String {
    let mut o = String::new();
    for f in findings.iter().filter(|f| f.trust != Trust::Allowed) {
        o += &format!(
            "{}\n",
            json!({"event": "threat", "time": now, "path": f.shown, "sha256": f.sha256, "detections": f.detections,
                   "quarantine_id": f.quarantine_id, "quarantine_error": f.error})
        );
    }
    o + &format!(
        "{}\n",
        json!({"event": "scan_finished", "time": now, "kind": "offline", "reason": "clé de secours", "scanned": s.scanned,
               "threats": s.threats, "errors": s.errors, "seconds": s.seconds, "cancelled": !s.complete})
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(date(0, 0), "1970-01-01 00:00");
        assert_eq!(date(1_798_468_800, 3600), "2026-12-28 15:40");
        assert_eq!(date(1_709_164_800, 0), "2024-02-29 00:00");
    }

    #[test]
    fn journal_lines_are_valid_json() {
        let f = Finding { path: "/mnt/0/a".into(), shown: "C:\\a\"b".into(), sha256: "00".into(), detections: vec![], trust: Trust::Threat, quarantine_id: Some("x-1".into()), error: None };
        let t = events(5, &KeyScan { scanned: 9, complete: true, ..Default::default() }, &[f]);
        let l: Vec<serde_json::Value> = t.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!((l[0]["event"].as_str(), l[0]["path"].as_str()), (Some("threat"), Some("C:\\a\"b")));
        assert_eq!((l[1]["kind"].as_str(), l[1]["cancelled"].as_bool()), (Some("offline"), Some(false)));
    }
}
