//! **Rapport du journal**, imprimable, séparé du rapport comportemental.
//!
//! Deux rapports, un par onglet du journal :
//! - les alertes de la protection (menaces, rançongiciels, lancements suspects,
//!   pièges, autoprotection...) ;
//! - les arrêts et redémarrages de l'ordinateur, d'après le journal de Windows.

use crate::behavior_report::{alert_from_event, esc, s, sev_of, t, Alert, CSS, TIME_SCRIPT};
use serde_json::Value;
use std::fmt::Write as _;

/// Nombre de lignes au plus : au-delà, le navigateur peine à imprimer.
const MAX_ROWS: usize = 2000;
/// Règles citées par menace ; un seul fichier peut en déclencher des centaines.
const MAX_RULES: usize = 3;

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

/// Rapport de l'onglet « Alertes de la protection ». `events` : journal de Nguba.
pub fn render_alerts(h: &Header, events: &[Value]) -> String {
    let since = h.now.saturating_sub(h.days * 86_400);
    let mut l: Vec<Alert> = events.iter().filter_map(line).filter(|a| a.time >= since).collect();
    l.sort_by_key(|a| std::cmp::Reverse(a.time));
    let count = |f: &dyn Fn(&Alert) -> bool| l.iter().filter(|a| f(a)).count();
    let cards = [
        ("Événements", l.len()),
        ("Critiques", count(&|a| a.severity == "critique")),
        ("Élevées", count(&|a| a.severity == "élevée")),
        ("Moyennes et faibles", count(&|a| matches!(a.severity, "moyenne" | "faible"))),
        ("Mis en quarantaine", count(&|a| a.actions.contains("quarantaine"))),
    ];
    let mut b = String::from("<h2>Alertes de la protection</h2>");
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
        let h = render_alerts(&head(), &ev);
        assert!(h.contains(r"C:\Users\a\&lt;b&gt;.exe") && h.contains("PC &lt;1&gt;") && !h.contains("<b>.exe"));
        assert!(h.contains("R0, R1, R2 et 612 autres règles") && !h.contains("R3,"));
        assert!(h.contains("Redémarrage prévu") && h.contains("4 fichier(s) remis") && h.contains("normal → alerte") && h.contains("1.2.3.4"));
        assert!(!h.contains("vieux.exe"), "hors période");
        assert!(h.contains("<div class=\"k\">Événements</div><div class=\"v\">5</div>"));
        assert!(h.contains("<div class=\"k\">Mis en quarantaine</div><div class=\"v\">1</div>"));
        assert!(render_alerts(&head(), &[]).contains("Aucune alerte"));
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
