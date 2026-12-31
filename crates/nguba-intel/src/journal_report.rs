//! **Rapport du journal**, imprimable, séparé du rapport comportemental.
//!
//! Trois rapports, un par onglet du journal :
//! - les alertes de la protection (menaces, rançongiciels, lancements suspects,
//!   pièges, autoprotection...), avec l'historique des analyses antivirus ;
//! - les arrêts et redémarrages de l'ordinateur, d'après le journal de Windows ;
//! - l'historique des analyses antivirus seul.

use crate::behavior_report::{alert_from_event, esc, s, sev_of, t, Alert, CSS, TIME_SCRIPT};
use serde_json::Value;
use std::fmt::Write as _;

/// Nombre de lignes au plus : au-delà, le navigateur peine à imprimer.
const MAX_ROWS: usize = 2000;
/// Règles citées par menace ; un seul fichier peut en déclencher des centaines.
const MAX_RULES: usize = 3;
/// Fichiers détectés affichés par analyse.
const MAX_FILES: usize = 20;

pub struct Header {
    pub now: u64,
    /// Période couverte (jours).
    pub days: u64,
    pub computer: String,
    pub version: String,
}

fn strings(v: &Value, k: &str) -> Vec<String> {
    v.get(k).and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).map(str::to_string).collect()).unwrap_or_default()
}

fn number(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(|x| x.as_u64()).unwrap_or(0)
}

/// Ligne du rapport pour un événement du journal de Nguba.
fn line(e: &Value) -> Option<Alert> {
    let kind = s(e, "event");
    let mut a = alert_from_event(e).or_else(|| {
        let (severity, source, title, detail, actions) = match kind.as_str() {
            "self_protection" => {
                let title = if s(e, "title").is_empty() { "Autoprotection".into() } else { s(e, "title") };
                (if s(e, "severity") == "info" { "info" } else { "moyenne" }, "Système", title, s(e, "detail"), String::new())
            }
            "files_restored" => ("info", "Coffre", format!("{} fichier(s) remis en état", number(e, "restored")), strings(e, "samples").join(" ; "), if number(e, "failed") > 0 { format!("{} échec(s)", number(e, "failed")) } else { String::new() }),
            "posture_changed" => ("info", "Posture", format!("Niveau de protection : {} → {}", s(e, "from"), s(e, "to")), s(e, "cause"), strings(e, "measures").join(" · ")),
            "learned" => ("info", "Apprentissage", "Indicateur retenu".into(), format!("{} : {}", s(e, "value"), s(e, "reason")), String::new()),
            _ => return None,
        };
        Some(Alert { time: number(e, "time"), severity, source, title, program: String::new(), detail, actions })
    })?;
    // Chemin complet : c'est ce qu'il faut pour retrouver le fichier.
    let full = match kind.as_str() {
        "threat" | "risky_file" => s(e, "path"),
        "exploit_behavior" if !s(e, "culprit").is_empty() => s(e, "culprit"),
        "exploit_behavior" | "behavior" | "script_threat" | "decoy_touched" | "files_restored" => s(e, "image"),
        _ => String::new(),
    };
    if !full.is_empty() {
        a.program = full;
    }
    if kind == "threat" {
        let rules: Vec<String> = e.get("detections").and_then(|d| d.as_array()).map(|d| d.iter().map(|x| s(x, "rule")).collect()).unwrap_or_default();
        a.detail = rules.iter().take(MAX_RULES).cloned().collect::<Vec<_>>().join(", ");
        if rules.len() > MAX_RULES {
            let _ = write!(a.detail, " et {} autres règles", rules.len() - MAX_RULES);
        }
    }
    Some(a)
}

fn page(h: &Header, title: &str, cards: &[(&str, usize)], body: &str, method: &str) -> String {
    let comp = esc(&h.computer);
    let mut out = format!(
        "<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>{title} - {comp}</title><style>{CSS}</style></head><body>\
<div class=\"toolbar\"><span>Imprimez ce rapport ou enregistrez-le en PDF (choisir « Enregistrer au format PDF » comme imprimante).</span><button onclick=\"window.print()\">Imprimer</button></div>\
<div class=\"page\"><header><div><div class=\"brand\">NGUBA</div><h1>{title}</h1></div>\
<div class=\"meta\">Ordinateur : <b>{comp}</b><br>Période : {} derniers jours<br>Établi le {}<br>Nguba {}</div></header><div class=\"cards\">",
        h.days,
        t(h.now),
        esc(&h.version)
    );
    for (k, n) in cards {
        let _ = write!(out, "<div class=\"card\"><div class=\"k\">{k}</div><div class=\"v\">{n}</div></div>");
    }
    let _ = write!(out, "</div>{body}<footer>{method}</footer></div>{TIME_SCRIPT}</body></html>");
    out
}

fn cut_note(total: usize) -> String {
    if total > MAX_ROWS { format!("<p class=\"muted small\">Les {MAX_ROWS} plus récents sont affichés, sur {total}.</p>") } else { String::new() }
}

fn duration(seconds: f64) -> String {
    let s = seconds.max(0.0).round() as u64;
    match s {
        0..=59 => format!("{s} s"),
        60..=3599 => format!("{} min {:02}", s / 60, s % 60),
        _ => format!("{} h {:02}", s / 3600, s % 3600 / 60),
    }
}

/// Milliers séparés par une espace insécable : 1 234 567.
fn thousands(n: u64) -> String {
    let d = n.to_string();
    let mut o = String::new();
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i).is_multiple_of(3) {
            o.push('\u{a0}');
        }
        o.push(c);
    }
    o
}

/// Fichiers détectés pendant une analyse, et ce qui en a été fait.
fn scan_files(e: &Value) -> String {
    let files = e.get("files").and_then(|f| f.as_array()).map(Vec::as_slice).unwrap_or_default();
    let mut o = String::new();
    for f in files.iter().take(MAX_FILES) {
        let state = match s(f, "held").as_str() {
            _ if f["quarantined"] == true => "mis en quarantaine",
            "likely_false" => "fausse alerte probable",
            "review" => "à vérifier",
            _ => "laissé en place",
        };
        let _ = write!(o, "<div class=\"small\"><span class=\"mono\">{}</span> <span class=\"muted\">({}) : {state}</span></div>", esc(&s(f, "path")), esc(&strings(f, "rules").join(", ")));
    }
    let more = number(e, "found").saturating_sub(files.len().min(MAX_FILES) as u64);
    if more > 0 {
        let _ = write!(o, "<div class=\"small muted\">et {more} de plus</div>");
    }
    o
}

/// Historique des analyses, les plus récentes d'abord.
fn scan_section(scans: &[&Value]) -> String {
    let mut b = String::from("<h2>Historique des analyses antivirus</h2>");
    if scans.is_empty() {
        b.push_str("<p class=\"muted\">Aucune analyse enregistrée sur la période.</p>");
        return b;
    }
    b.push_str(&cut_note(scans.len()));
    b.push_str("<table><tr><th>Date de fin</th><th>Analyse</th><th>Fichiers vérifiés</th><th>Menaces</th><th>Durée</th><th>Résultat</th></tr>");
    for e in scans.iter().take(MAX_ROWS) {
        let kind = match s(e, "kind").as_str() {
            "quick" => "Rapide".to_string(),
            "full" => "Complète".into(),
            "custom" => "Personnalisée".into(),
            "usb" => "Disque ou clé USB".into(),
            "offline" => "Hors ligne".into(),
            k => k.to_string(),
        };
        let threats = number(e, "threats");
        let mut result = String::from(match (e["cancelled"] == true, threats) {
            (true, _) => "Arrêtée avant la fin",
            (false, 0) => "Terminée, aucune menace",
            _ => "Terminée",
        });
        if number(e, "errors") > 0 {
            let _ = write!(result, ", {} fichier(s) illisible(s)", thousands(number(e, "errors")));
        }
        if number(e, "quick_checks") > 0 {
            let _ = write!(result, ", {} gros fichier(s) contrôlé(s) rapidement", thousands(number(e, "quick_checks")));
        }
        if number(e, "partial_reads") > 0 {
            let _ = write!(result, ", {} lu(s) en partie", thousands(number(e, "partial_reads")));
        }
        let _ = write!(
            b,
            "<tr><td class=\"small\">{}</td><td><b>{}</b><div class=\"small muted\">{}</div><div class=\"small mono\">{}</div></td><td>{}</td><td>{}</td><td class=\"small\">{}</td><td class=\"small\">{result}{}</td></tr>",
            t(number(e, "time")),
            esc(&kind),
            esc(&s(e, "reason")),
            strings(e, "targets").iter().map(|x| esc(x)).collect::<Vec<_>>().join("<br>"),
            thousands(number(e, "scanned")),
            if threats > 0 { format!("<span class=\"sev s-élevée\">{threats}</span>") } else { "0".into() },
            duration(e.get("seconds").and_then(|x| x.as_f64()).unwrap_or(0.0)),
            scan_files(e)
        );
    }
    b.push_str("</table>");
    b
}

fn recent_scans<'a>(h: &Header, scans: &'a [Value]) -> Vec<&'a Value> {
    let since = h.now.saturating_sub(h.days * 86_400);
    let mut l: Vec<&Value> = scans.iter().filter(|e| number(e, "time") >= since).collect();
    l.sort_by_key(|e| std::cmp::Reverse(number(e, "time")));
    l
}

/// Rapport de l'onglet « Historique des analyses ».
pub fn render_scans(h: &Header, scans: &[Value]) -> String {
    let l = recent_scans(h, scans);
    let cards = [
        ("Analyses antivirus", l.len()),
        ("Avec menaces", l.iter().filter(|e| number(e, "threats") > 0).count()),
        ("Arrêtées avant la fin", l.iter().filter(|e| e["cancelled"] == true).count()),
    ];
    page(h, "Journal : historique des analyses", &cards, &scan_section(&l), "Source : journal de Nguba sur cet ordinateur. Rien n'a été envoyé en ligne.")
}

/// Rapport de l'onglet « Alertes de la protection ». `events` : journal de
/// Nguba ; `scans` : analyses terminées (`scan_finished`), de toute origine.
pub fn render_alerts(h: &Header, events: &[Value], scans: &[Value]) -> String {
    let since = h.now.saturating_sub(h.days * 86_400);
    let mut l: Vec<Alert> = events.iter().filter_map(line).filter(|a| a.time >= since).collect();
    l.sort_by_key(|a| std::cmp::Reverse(a.time));
    let scans = recent_scans(h, scans);
    let count = |f: &dyn Fn(&Alert) -> bool| l.iter().filter(|a| f(a)).count();
    let cards = [
        ("Événements", l.len()),
        ("Critiques", count(&|a| a.severity == "critique")),
        ("Élevées", count(&|a| a.severity == "élevée")),
        ("Moyennes et faibles", count(&|a| matches!(a.severity, "moyenne" | "faible"))),
        ("Mis en quarantaine", count(&|a| a.actions.contains("quarantaine"))),
        ("Analyses antivirus", scans.len()),
    ];
    // L'historique d'abord : la liste des alertes peut faire des dizaines de pages.
    let mut b = scan_section(&scans);
    b.push_str("<h2>Alertes de la protection</h2>");
    if l.is_empty() {
        b.push_str("<p class=\"muted\">Aucune alerte sur la période.</p>");
    } else {
        b.push_str(&cut_note(l.len()));
        b.push_str("<table><tr><th>Date</th><th>Gravité</th><th>Origine</th><th>Alerte</th><th>Programme ou fichier</th><th>Réaction</th></tr>");
        for a in l.iter().take(MAX_ROWS) {
            let _ = write!(
                b,
                "<tr><td class=\"small\">{}</td><td><span class=\"sev s-{sev}\">{sev}</span></td><td>{}</td><td><b>{}</b><div class=\"small muted\">{}</div></td><td class=\"mono\">{}</td><td class=\"small\">{}</td></tr>",
                t(a.time),
                a.source,
                esc(&a.title),
                esc(&a.detail),
                esc(&a.program),
                esc(&a.actions),
                sev = a.severity
            );
        }
        b.push_str("</table>");
    }
    page(h, "Journal : alertes de la protection", &cards, &b, "Source : journal de Nguba sur cet ordinateur. Rien n'a été envoyé en ligne. Une alerte est un signal à vérifier, pas une preuve.")
}

/// Rapport de l'onglet « Arrêts et redémarrages ». `events` : événements de
/// Windows déjà expliqués ; `all` : garder aussi les démarrages et arrêts normaux.
pub fn render_system(h: &Header, events: &[Value], all: bool) -> String {
    // Mêmes comptes que l'écran : Windows écrit plusieurs événements pour un
    // même arrêt anormal (41) ou un même écran bleu (1001), un seul est compté.
    let count = |kinds: &[&str]| events.iter().filter(|e| kinds.contains(&s(e, "kind").as_str())).count();
    let once = |kind: &str, id: u64| events.iter().filter(|e| s(e, "kind") == kind && number(e, "id") == id).count();
    let cards = [
        ("Arrêts anormaux", once("unexpected_shutdown", 41)),
        ("Écrans bleus", once("bluescreen", 1001)),
        ("Arrêts et redémarrages demandés", count(&["restart_requested", "shutdown_requested"])),
        ("Mises à jour Windows", count(&["update_installed", "update_failed"])),
        ("Plantages de Nguba", count(&["service_crashed", "app_crashed"])),
    ];
    let mut l: Vec<&Value> = events.iter().filter(|e| all || !matches!(s(e, "kind").as_str(), "boot" | "clean_shutdown" | "update_installed")).collect();
    l.sort_by_key(|e| std::cmp::Reverse(number(e, "time")));
    let mut b = String::from("<h2>Arrêts et redémarrages</h2>");
    if l.is_empty() {
        b.push_str("<p class=\"muted\">Rien à signaler sur la période.</p>");
    } else {
        b.push_str(&cut_note(l.len()));
        b.push_str("<table><tr><th>Date</th><th>Gravité</th><th>Événement</th><th>Détails</th></tr>");
        for e in l.iter().take(MAX_ROWS) {
            let sev = sev_of(&s(e, "severity"));
            let details: Vec<String> = e
                .get("details")
                .and_then(|d| d.as_array())
                .map(|d| d.iter().filter_map(|x| Some((x.get(0)?.as_str()?, x.get(1)?.as_str()?))).filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{} : {}", esc(k), esc(v))).collect())
                .unwrap_or_default();
            let _ = write!(
                b,
                "<tr><td class=\"small\">{}</td><td><span class=\"sev s-{sev}\">{sev}</span></td><td><b>{}</b><div class=\"small muted\">{}</div></td><td class=\"small\">{}</td></tr>",
                t(number(e, "time")),
                esc(&s(e, "title")),
                esc(&s(e, "explanation")),
                details.join("<br>")
            );
        }
        b.push_str("</table>");
    }
    page(h, "Journal : arrêts et redémarrages", &cards, &b, "Source : journal d'événements de Windows sur cet ordinateur. Rien n'a été envoyé en ligne.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn head() -> Header {
        Header { now: 1_000_000, days: 7, computer: "PC <1>".into(), version: "1.2.0".into() }
    }

    #[test]
    fn alerts_keep_period_paths_and_escape() {
        let many: Vec<Value> = (0..615).map(|i| json!({"rule": format!("R{i}")})).collect();
        let ev = [
            json!({"event":"threat","time":999_000,"path":r"C:\Users\a\<b>.exe","detections":many,"quarantine_id":"q"}),
            json!({"event":"self_protection","time":999_100,"severity":"info","title":"Redémarrage prévu","detail":"ok"}),
            json!({"event":"files_restored","time":999_200,"restored":4,"failed":0,"samples":["a.docx"],"image":null}),
            json!({"event":"posture_changed","time":999_300,"from":"normal","to":"alerte","cause":"piège","measures":["x"]}),
            json!({"event":"learned","time":999_400,"kind":"ip","value":"1.2.3.4","reason":"piège"}),
            json!({"event":"threat","time":10,"path":r"C:\vieux.exe","detections":[]}),
            json!({"event":"scan_started","time":999_500}),
        ];
        let h = render_alerts(&head(), &ev, &[]);
        assert!(h.contains(r"C:\Users\a\&lt;b&gt;.exe") && h.contains("PC &lt;1&gt;") && !h.contains("<b>.exe"));
        assert!(h.contains("R0, R1, R2 et 612 autres règles") && !h.contains("R3,"));
        assert!(h.contains("Redémarrage prévu") && h.contains("4 fichier(s) remis") && h.contains("normal → alerte") && h.contains("1.2.3.4"));
        assert!(!h.contains("vieux.exe"), "hors période");
        assert!(h.contains("<div class=\"k\">Événements</div><div class=\"v\">5</div>"));
        assert!(h.contains("<div class=\"k\">Mis en quarantaine</div><div class=\"v\">1</div>"));
        assert!(render_alerts(&head(), &[], &[]).contains("Aucune alerte"));
    }

    #[test]
    fn scan_history_is_in_the_alerts_report() {
        let scans = [
            json!({"event":"scan_finished","time":999_000,"kind":"quick","reason":"analyse planifiée","scanned":1_234_567,"threats":0,"errors":0,"seconds":75.2,"cancelled":false}),
            json!({"event":"scan_finished","time":999_500,"kind":"custom","reason":"lancée par vous","targets":[r"D:\<i>"],"scanned":10,"threats":1,"errors":2,"seconds":10_100.0,"cancelled":true,"found":25,
                   "files":[{"path":r"D:\<i>\v.exe","rules":["EICAR"],"quarantined":true,"held":null},{"path":"D:\\s.dll","rules":["X"],"quarantined":false,"held":"likely_false"}]}),
            json!({"event":"scan_finished","time":10,"kind":"full","reason":"vieille","scanned":1,"threats":0,"errors":0,"seconds":1.0,"cancelled":false}),
        ];
        let h = render_alerts(&head(), &[], &scans);
        assert!(h.contains("<div class=\"k\">Analyses antivirus</div><div class=\"v\">2</div>"));
        assert!(h.contains("1\u{a0}234\u{a0}567") && h.contains("1 min 15") && h.contains("Terminée, aucune menace"));
        assert!(h.contains("2 h 48") && h.contains("Arrêtée avant la fin, 2 fichier(s) illisible(s)") && h.contains("et 23 de plus"));
        assert!(h.contains(r"D:\&lt;i&gt;\v.exe") && !h.contains("<i>"));
        assert!(h.contains("mis en quarantaine") && h.contains("fausse alerte probable"));
        assert!(!h.contains("vieille"), "hors période");
        let only = render_scans(&head(), &scans);
        assert!(only.contains("<div class=\"k\">Avec menaces</div><div class=\"v\">1</div>") && only.contains("1 min 15") && !only.contains("Alertes de la protection"));
        assert!(h.find("lancée par vous") < h.find("analyse planifiée"), "la plus récente d'abord");
        assert!(render_alerts(&head(), &[], &[]).contains("Aucune analyse enregistrée"));
    }

    #[test]
    fn system_report_hides_normal_starts_unless_asked() {
        let ev = [
            json!({"time":999_000,"kind":"boot","severity":"info","title":"Démarrage normal","explanation":"","details":[]}),
            json!({"time":999_100,"id":41,"kind":"unexpected_shutdown","severity":"grave","title":"Coupure de courant","explanation":"batterie ?","details":[["Code","0x0"],["Vide",""]]}),
        ];
        let h = render_system(&head(), &ev, false);
        assert!(h.contains("Coupure de courant") && h.contains("s-critique") && h.contains("Code : 0x0"));
        assert!(h.contains("<div class=\"k\">Arrêts anormaux</div><div class=\"v\">1</div>"));
        assert!(!h.contains("Vide") && !h.contains("Démarrage normal"));
        assert!(render_system(&head(), &ev, true).contains("Démarrage normal"));
        assert!(!h.contains("Alertes de la protection"), "chaque rapport ne traite que son onglet");
    }
}
