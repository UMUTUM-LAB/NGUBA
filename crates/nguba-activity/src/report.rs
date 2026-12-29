//! Construction du rapport, sans donnée personnelle.

use nguba_engine::allow::Allowed;
use nguba_intel::{Finding, Status};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

const HIDDEN: &str = "[masqué]";
/// Au-delà, le rapport garde les lignes les plus fréquentes.
const MAX_ROWS: usize = 200;

/// Ce qui ne vient pas du journal.
#[derive(Debug, Default)]
pub struct Context {
    pub nguba: String,
    /// Version de Windows, par exemple « 10.0.26100 ».
    pub windows: String,
    pub rules_version: u64,
    pub protection: bool,
    /// Compte, ordinateur, domaine : jamais laissés dans le rapport.
    pub personal: Vec<String>,
}

/// Une sorte d'alerte et le nombre de fois où elle est apparue.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Alert {
    pub alerte: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regles: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gravite: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub programme: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lance_par: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dossier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signe: Option<bool>,
    /// Empreinte, pour un programme seulement (jamais pour un document).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// Ce que Nguba a fait.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub suite: String,
    #[serde(default)]
    pub nombre: u64,
}

/// Une alerte que l'utilisateur a jugée fausse.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decision {
    pub decision: String,
    pub regles: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub programme: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signe: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Report {
    pub format: u32,
    /// Tiré au sort pour chaque rapport : évite de compter deux fois le même
    /// envoi, sans relier entre eux les rapports d'un ordinateur.
    pub id: String,
    /// Jours couverts, sans l'heure (« 2026-12-21 »).
    pub du: String,
    pub au: String,
    pub nguba: String,
    pub windows: String,
    pub signatures: u64,
    pub protection_active: bool,
    pub alertes: Vec<Alert>,
    pub decisions: Vec<Decision>,
    /// Analyses, arrêts et échecs : nom et nombre.
    pub compteurs: BTreeMap<String, u64>,
}

/// Rapport des événements datés de `since` (exclu) à `now` (inclus).
pub fn build(ctx: &Context, events: &[Value], allowed: &[Allowed], findings: &[Finding], since: u64, now: u64) -> Report {
    let clean = Cleaner::new(&ctx.personal);
    let within = |t: u64| t > since && t <= now;
    let mut alerts: BTreeMap<Alert, u64> = BTreeMap::new();
    let mut counters: BTreeMap<String, u64> = BTreeMap::new();
    for ev in events.iter().filter(|e| e["time"].as_u64().is_some_and(within)) {
        if let Some(a) = clean.alert(ev) {
            *alerts.entry(a).or_default() += 1;
        }
        count(ev, &mut counters);
    }
    for f in findings.iter().filter(|f| within(f.last_seen)) {
        *alerts.entry(clean.finding(f)).or_default() += 1;
    }
    let mut alertes: Vec<Alert> = alerts.into_iter().map(|(a, nombre)| Alert { nombre, ..a }).collect();
    alertes.sort_by_key(|a| std::cmp::Reverse(a.nombre));
    alertes.truncate(MAX_ROWS);

    let mut decisions: Vec<Decision> = allowed.iter().filter(|a| within(a.added)).map(|a| clean.allowed(a)).collect();
    // La date du « C'est normal » n'est pas connue : celle de la dernière activité sert de repère.
    decisions.extend(findings.iter().filter(|f| f.status == Status::Allowed && within(f.last_seen)).map(|f| Decision {
        decision: "activité réseau jugée normale".into(),
        regles: vec![f.kind.tag().into()],
        programme: f.exe.as_deref().map(|p| clean.program(p).0).unwrap_or_default(),
        signe: f.signed,
        sha256: String::new(),
    }));
    decisions.truncate(MAX_ROWS);

    Report {
        format: crate::CONTENT_VERSION,
        id: String::new(),
        du: day(since),
        au: day(now),
        nguba: clean.word(&ctx.nguba),
        windows: clean.word(&ctx.windows),
        signatures: ctx.rules_version,
        protection_active: ctx.protection,
        alertes,
        decisions,
        compteurs: counters,
    }
}

fn count(ev: &Value, c: &mut BTreeMap<String, u64>) {
    let mut add = |k: &str, n: u64| {
        if n > 0 {
            *c.entry(k.into()).or_default() += n;
        }
    };
    match ev["event"].as_str().unwrap_or("") {
        "scan_finished" => {
            add("analyses automatiques", 1);
            add("analyses arrêtées", ev["cancelled"].as_bool().unwrap_or(false) as u64);
            add("fichiers analysés", ev["scanned"].as_u64().unwrap_or(0));
            add("fichiers illisibles", ev["errors"].as_u64().unwrap_or(0));
            add("secondes d'analyse", ev["seconds"].as_f64().unwrap_or(0.0) as u64);
        }
        "update_failed" => add("mises à jour des signatures échouées", 1),
        "files_restored" => {
            add("fichiers récupérés", ev["restored"].as_u64().unwrap_or(0));
            add("fichiers non récupérés", ev["failed"].as_u64().unwrap_or(0));
        }
        "self_protection" => match ev["kind"].as_str().unwrap_or("") {
            "service_crashed" => add("pannes de la protection", 1),
            "service_killed" | "recovered" => add("arrêts forcés de la protection", 1),
            "pc_unexpected" => add("arrêts brutaux de l'ordinateur", 1),
            "harden_failed" => add("autoprotection incomplète", 1),
            _ => {}
        },
        _ => {}
    }
}

struct Cleaner {
    /// En minuscules.
    personal: Vec<String>,
}

impl Cleaner {
    fn new(personal: &[String]) -> Self {
        // Un nom de compte d'une ou deux lettres masquerait presque tout.
        Self { personal: personal.iter().map(|p| p.trim().to_lowercase()).filter(|p| p.chars().count() >= 3).collect() }
    }

    fn is_personal(&self, s: &str) -> bool {
        let l = s.to_lowercase();
        self.personal.iter().any(|p| l.contains(p.as_str()))
    }

    /// Identifiant court (règle, gravité, version) : tout autre texte est masqué.
    fn word(&self, s: &str) -> String {
        let ok = s.len() <= 100 && s.chars().all(|c| c.is_ascii_alphanumeric() || "éè_-.:".contains(c));
        if ok && !self.is_personal(s) { s.into() } else { HIDDEN.into() }
    }

    fn words(&self, v: &Value) -> Vec<String> {
        let mut l: Vec<String> = v.as_array().into_iter().flatten().filter_map(Value::as_str).map(|s| self.word(s)).collect();
        l.sort();
        l.dedup();
        l.truncate(20);
        l
    }

    /// Nom du programme et sorte de dossier. Le nom n'est gardé que dans les
    /// dossiers de Windows et des logiciels installés pour tout l'ordinateur :
    /// ailleurs, il peut avoir été choisi par l'utilisateur.
    fn program(&self, path: &str) -> (String, String) {
        let p = path.replace('/', "\\").to_lowercase();
        let p = p.strip_prefix(r"\\?\").unwrap_or(&p);
        let Some((dir, name)) = p.rsplit_once('\\') else { return (HIDDEN.into(), "inconnu".into()) };
        let below = dir.split_once(":\\").map_or("", |(_, d)| d);
        let first = below.split('\\').next().unwrap_or("");
        let (place, shown) = match first {
            // Un dossier où tout le monde peut écrire n'est pas un dossier de Windows.
            "windows" if !below.starts_with(r"windows\temp") => ("Windows", true),
            "program files" | "program files (x86)" => ("logiciels installés", true),
            "programdata" => ("données des logiciels", false),
            "users" if below.contains(r"\appdata\local\temp") => ("fichiers temporaires", false),
            "users" if below.contains(r"\appdata\") => ("logiciels de l'utilisateur", false),
            "users" if below.contains(r"\downloads") => ("téléchargements", false),
            "users" => ("dossiers de l'utilisateur", false),
            "windows" => ("fichiers temporaires", false),
            _ => ("autre", false),
        };
        // Des paramètres collés au chemin feraient sortir un bout de ligne de commande.
        let plain = name.len() <= 64 && is_program(name) && !p.contains(['"', '@']) && !p.contains(".exe ");
        let keep = shown && plain && !self.is_personal(name);
        (if keep { name.into() } else { HIDDEN.into() }, place.into())
    }

    fn sha(&self, path: &str, v: &Value) -> String {
        let s = v.as_str().unwrap_or("");
        if is_program(&path.to_lowercase()) && s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) { s.to_lowercase() } else { String::new() }
    }

    fn alert(&self, ev: &Value) -> Option<Alert> {
        let st = |k: &str| ev[k].as_str().unwrap_or("");
        let word = |k: &str| if st(k).is_empty() { String::new() } else { self.word(st(k)) };
        let program = |k: &str| if st(k).is_empty() { (String::new(), String::new()) } else { self.program(st(k)) };
        let mut a = Alert { suite: outcome(ev).into(), signe: ev["signed"].as_bool(), ..Default::default() };
        match st("event") {
            "threat" => {
                a.alerte = "menace".into();
                let rules: Vec<Value> = ev["detections"].as_array().into_iter().flatten().map(|d| d["rule"].clone()).collect();
                a.regles = self.words(&Value::Array(rules));
                (a.programme, a.dossier) = program("path");
                a.sha256 = self.sha(st("path"), &ev["sha256"]);
            }
            "risky_file" => {
                a.alerte = "programme inconnu à risque".into();
                a.gravite = word("level");
                a.score = ev["score"].as_u64();
                (a.programme, a.dossier) = program("path");
                a.sha256 = self.sha(st("path"), &ev["sha256"]);
            }
            "behavior" => {
                a.alerte = "rançongiciel possible".into();
                a.gravite = word("level");
                a.score = ev["score"].as_u64();
                (a.programme, a.dossier) = program("image");
            }
            "exploit_behavior" => {
                a.alerte = "lancement suspect".into();
                a.regles = vec![word("rule")];
                a.gravite = word("severity");
                (a.programme, a.dossier) = program("image");
                a.lance_par = program("parent_image").0;
            }
            "script_threat" => {
                a.alerte = "script suspect".into();
                a.regles = self.words(&ev["rules"]);
                a.score = ev["score"].as_u64();
                (a.programme, a.dossier) = program("image");
            }
            "decoy_touched" => {
                a.alerte = "fichier piège ouvert".into();
                a.regles = vec![word("kind")];
                a.gravite = word("severity");
                (a.programme, a.dossier) = program("image");
            }
            "exfiltration_suspected" => {
                a.alerte = "fuite de données possible".into();
                a.gravite = word("severity");
                (a.programme, a.dossier) = program("exe");
            }
            // Ni l'adresse ni les noms de compte visés.
            "logon_attack" => {
                a.alerte = "essais de mots de passe".into();
                a.regles = vec![word("kind")];
                a.gravite = word("severity");
            }
            _ => return None,
        }
        Some(a)
    }

    /// Ni l'adresse, ni le domaine, ni le pays, ni l'opérateur.
    fn finding(&self, f: &Finding) -> Alert {
        let (programme, dossier) = f.exe.as_deref().map(|p| self.program(p)).unwrap_or_default();
        Alert {
            alerte: "activité réseau".into(),
            regles: vec![f.kind.tag().into()],
            gravite: serde_json::to_value(f.severity).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default(),
            programme,
            dossier,
            signe: f.signed,
            ..Default::default()
        }
    }

    fn allowed(&self, a: &Allowed) -> Decision {
        let path = a.path.to_string_lossy();
        Decision {
            decision: "fichier autorisé".into(),
            regles: a.rules.iter().take(20).map(|r| self.word(r)).collect(),
            programme: self.program(&path).0,
            signe: None,
            sha256: self.sha(&path, &Value::String(a.sha256.clone())),
        }
    }
}

fn is_program(name: &str) -> bool {
    [".exe", ".dll", ".sys", ".scr", ".msi", ".ocx", ".cpl", ".com"].iter().any(|e| name.ends_with(e))
}

/// Ce que Nguba a fait, sans recopier le texte (il contient des noms).
fn outcome(ev: &Value) -> &'static str {
    let has = |f: &dyn Fn(&str) -> bool| ev["actions"].as_array().is_some_and(|a| a.iter().filter_map(Value::as_str).any(f));
    if ev["quarantine_id"].is_string() || has(&|t| t.contains("quarantaine") && !t.contains("impossible")) {
        "quarantaine"
    } else if has(&|t| t == nguba_monitor::ALLOWED_ACTION) {
        "autorisé par l'utilisateur"
    } else if ev["held"] == "likely_false" {
        "fausse alerte probable"
    } else if ev["held"] == "review" {
        "à vérifier"
    } else if ev["quarantine_error"].is_string() {
        "quarantaine impossible"
    } else if has(&|t| t.contains("arrêté") && !t.contains("non arrêté")) {
        "programme arrêté"
    } else {
        "signalé"
    }
}

/// Date civile UTC (algorithme de Howard Hinnant).
fn day(secs: u64) -> String {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_798_473_600; // 28/12/2026
    const SHA: &str = "eed5c861bc3358f097394a218fba79ccb3aadf56f40c3334856cc33943433857";

    fn ctx() -> Context {
        Context { nguba: "1.1.0".into(), windows: "10.0.26100".into(), rules_version: 7, protection: true, personal: vec!["Amina".into(), "PC-COMPTA".into()] }
    }

    fn report(events: &[Value]) -> Report {
        build(&ctx(), events, &[], &[], NOW - 1000, NOW)
    }

    #[test]
    fn days() {
        assert_eq!(day(0), "1970-01-01");
        assert_eq!(day(NOW), "2026-12-28");
        assert_eq!(day(1_709_164_800), "2024-02-29");
    }

    #[test]
    fn nothing_personal_leaves_the_computer() {
        let t = NOW - 10;
        let events = [
            json!({"event":"threat","time":t,"path":"C:\\Users\\amina\\Downloads\\Bulletin de Paul.pdf","sha256":SHA,"detections":[{"rule":"Faux_PDF","author":"Paul"}],"quarantine_id":"q-1"}),
            json!({"event":"threat","time":t,"path":"C:\\Users\\amina\\Downloads\\CV Paul.exe","sha256":SHA,"detections":[{"rule":"Regle de Paul Martin"},{"rule":"amina_perso"}],"quarantine_id":null,"quarantine_error":"C:\\Users\\amina : refusé"}),
            json!({"event":"exploit_behavior","time":t,"rule":"office_shell","severity":"haute","title":"Paul","explanation":"Paul","image":"C:\\Windows\\System32\\cmd.exe","parent_image":"D:\\Paul\\outil.exe","cmdline":"cmd /c net use \\\\192.168.1.9 motdepasse","culprit":"D:\\Paul\\outil.exe","actions":["« outil.exe » arrêté"]}),
            json!({"event":"script_threat","time":t,"app":"PowerShell","image":"C:\\Windows\\System32\\powershell.exe","content_name":"C:\\Paul.ps1","score":70,"reasons":["Paul"],"rules":["PS_Cache"],"excerpt":"motdepasse","actions":[]}),
            json!({"event":"decoy_touched","time":t,"image":"C:\\Users\\amina\\x.exe","path":"C:\\Users\\amina\\.aws\\credentials","kind":"aws","title":"Paul","explanation":"Paul","severity":"critique","actions":[]}),
            json!({"event":"logon_attack","time":t,"kind":"brute_force","severity":"haute","source":"192.168.1.9","users":["Paul","amina"],"title":"192.168.1.9","actions":[]}),
            json!({"event":"exfiltration_suspected","time":t,"exe":"C:\\Program Files\\X\\sauvegarde pc-compta.exe","name":"Paul","remotes":["192.168.1.9 paul.fr"],"severity":"high"}),
            json!({"event":"behavior","time":t,"image":"C:\\Program Files\\X\\x.exe D:\\Paul.exe","level":"alert","score":60,"reasons":["Paul"],"samples":["D:\\Paul\\photo.jpg"],"actions":[]}),
            json!({"event":"risky_file","time":t,"path":"\\\\serveur\\Paul\\outil.exe","sha256":"pas une empreinte Paul","score":71,"level":"élevé","reasons":["Paul"],"signed":false}),
            json!({"event":"new_program_online","time":t,"exe":"D:\\Paul.exe","name":"Paul","remote":"192.168.1.9"}),
            json!({"event":"update_failed","time":t,"error":"C:\\Users\\amina\\Paul"}),
            json!({"event":"posture_changed","time":t,"cause":"Paul"}),
            json!({"event":"paul","time":t,"paul":"Paul"}),
        ];
        let allowed = [Allowed { sha256: SHA.into(), path: "C:\\Users\\amina\\Paul.exe".into(), rules: vec!["Règle Paul".into()], added: t }];
        let r = build(&ctx(), &events, &allowed, &[], NOW - 1000, NOW);
        let text = serde_json::to_string(&r).unwrap().to_lowercase();
        for word in ["paul", "amina", "compta", "192.168", "motdepasse", "\\\\", ".pdf", "aws\\", "serveur"] {
            assert!(!text.contains(word), "« {word} » dans {text}");
        }
        assert_eq!(r.alertes.len(), 9);
        assert_eq!(r.compteurs["mises à jour des signatures échouées"], 1);
    }

    #[test]
    fn keeps_what_helps_to_fix_a_false_alert() {
        let ev = json!({"event":"exploit_behavior","time":NOW,"rule":"agentic_framework","severity":"haute","image":"C:\\Windows\\SystemApps\\Microsoft.StartExperiencesApp.exe","parent_image":"C:\\Windows\\explorer.exe","actions":[]});
        let r = report(&[ev.clone(), ev]);
        assert_eq!(r.alertes.len(), 1);
        let a = &r.alertes[0];
        assert_eq!((a.nombre, a.regles[0].as_str(), a.programme.as_str(), a.lance_par.as_str(), a.suite.as_str()), (2, "agentic_framework", "microsoft.startexperiencesapp.exe", "explorer.exe", "signalé"));
        // Un nom de logiciel installé peut contenir une espace.
        let r = report(&[json!({"event":"behavior","time":NOW,"image":"C:\\Program Files\\7-Zip\\7z fm.exe","level":"block","score":100,"actions":["processus arrêté"]})]);
        assert_eq!((r.alertes[0].programme.as_str(), r.alertes[0].suite.as_str()), ("7z fm.exe", "programme arrêté"));
        // L'empreinte d'un programme part, pas celle d'un document.
        let t = |p: &str| report(&[json!({"event":"threat","time":NOW,"path":p,"sha256":SHA,"detections":[{"rule":"R"}]})]).alertes[0].sha256.clone();
        assert_eq!(t("C:\\Users\\amina\\x.exe"), SHA);
        assert_eq!(t("C:\\Users\\amina\\x.docx"), "");
    }

    /// Le serveur de réception refuse un champ inconnu : son essai relit ce fichier.
    /// Après un changement voulu : `NGUBA_ECRIRE=1 cargo test -p nguba-activity`.
    #[test]
    fn matches_the_example_read_by_the_server_test() {
        let t = NOW - 86_400;
        let events = [
            json!({"event":"threat","time":t,"path":"C:\\Users\\amina\\Downloads\\x.exe","sha256":SHA,"detections":[{"rule":"EICAR_Test_File"}],"quarantine_id":"q-1"}),
            json!({"event":"risky_file","time":t,"path":"C:\\Program Files\\Outil\\outil.exe","sha256":SHA,"score":71,"level":"élevé","signed":false}),
            json!({"event":"exploit_behavior","time":t,"rule":"office_shell","severity":"haute","image":"C:\\Windows\\System32\\cmd.exe","parent_image":"C:\\Program Files\\Office\\winword.exe","actions":["« cmd.exe » arrêté"]}),
            json!({"event":"scan_finished","time":t,"scanned":1200,"errors":2,"seconds":61.5,"cancelled":false}),
        ];
        let allowed = [Allowed { sha256: SHA.into(), path: "C:\\Program Files\\Outil\\outil.exe".into(), rules: vec!["EICAR_Test_File".into()], added: t }];
        let mut r = build(&ctx(), &events, &allowed, &[], NOW - 7 * 86_400, NOW);
        r.id = "0123456789abcdef0123456789abcdef".into();
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/reception/test/rapport-exemple.json");
        if std::env::var_os("NGUBA_ECRIRE").is_some() {
            std::fs::write(file, serde_json::to_string_pretty(&r).unwrap() + "\n").unwrap();
        }
        assert_eq!(serde_json::from_slice::<Report>(&std::fs::read(file).unwrap()).unwrap(), r);
    }

    #[test]
    fn outcomes() {
        let o = |v: Value| outcome(&v);
        assert_eq!(o(json!({"quarantine_id":"1"})), "quarantaine");
        assert_eq!(o(json!({"actions":["quarantaine impossible : x","processus arrêté"]})), "programme arrêté");
        assert_eq!(o(json!({"actions":["processus non arrêté"]})), "signalé");
        assert_eq!(o(json!({"actions":[nguba_monitor::ALLOWED_ACTION]})), "autorisé par l'utilisateur");
    }

    #[test]
    fn only_the_period() {
        let scan = |time: u64| json!({"event":"scan_finished","time":time,"scanned":10,"errors":0,"seconds":2.5,"cancelled":false});
        let r = report(&[scan(NOW - 1000), scan(NOW - 999), scan(NOW), scan(NOW + 1), json!({"event":"scan_finished"})]);
        assert_eq!(r.compteurs["analyses automatiques"], 2);
        assert_eq!(r.compteurs["fichiers analysés"], 20);
        assert!(!r.compteurs.contains_key("fichiers illisibles"));
    }
}
