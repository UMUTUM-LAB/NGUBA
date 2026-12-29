//! Habitudes réseau de chaque application : un serveur jamais vu jusque-là, ou des
//! connexions à intervalles réguliers quand personne n'utilise l'application.
//!
//! Beaucoup d'applications honnêtes font l'un ou l'autre (météo, messagerie). Nguba
//! ne prévient donc que si plusieurs signes vont ensemble ; le reste est seulement noté.

use crate::behavior::{verdict, Actor, Verdict};
use serde::Deserialize;

const DAY: u64 = 86_400;
/// Avant cette durée et ce nombre de jours d'activité, rien n'est « inhabituel ».
pub const LEARNING: (u64, u32) = (5 * DAY, 4);

/// Hébergeurs où chacun loue son propre nom : `x.web.app` et `y.web.app` sont deux sites.
const SHARED: &[&str] = &[
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "azureedge.net", "windows.net", "cloudapp.net", "herokuapp.com", "web.app", "firebaseapp.com", "firebaseio.com", "appspot.com",
    "run.app", "cloudfunctions.net", "workers.dev", "pages.dev", "r2.dev", "trycloudflare.com", "vercel.app", "netlify.app", "onrender.com", "railway.app", "fly.dev", "github.io", "gitlab.io",
    "ngrok.io", "ngrok.app", "ngrok-free.app", "loca.lt", "duckdns.org", "ddns.net", "no-ip.org", "hopto.org", "zapto.org", "sytes.net", "dynu.net", "blogspot.com", "supabase.co", "akamaized.net", "edgekey.net",
];
/// Seconds niveaux ouverts à tous sous un pays (`co.uk`, `com.cm`).
const SECOND: &[&str] = &["co", "com", "net", "org", "gov", "gouv", "ac", "edu", "or", "ne", "go", "gob", "mil", "asso", "nom", "sch"];
/// Services présents dans presque toutes les applications : leur apparition ne dit rien.
const COMMON: &[&str] = &[
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "ggpht.com", "youtube.com", "ytimg.com", "app-measurement.com", "crashlytics.com", "doubleclick.net",
    "googlesyndication.com", "googletagmanager.com", "google-analytics.com", "googleadservices.com", "facebook.com", "facebook.net", "fbcdn.net", "microsoft.com", "apple.com", "cloudflare.com", "jsdelivr.net",
    "unity3d.com", "appsflyer.com", "adjust.com", "branch.io", "sentry.io", "onesignal.com", "amplitude.com", "mixpanel.com", "bugsnag.com", "applovin.com",
];

/// Site auquel appartient un serveur (`a.b.exemple.co.uk` donne `exemple.co.uk`) ; vide si le nom n'est pas public.
pub fn site(host: &str) -> String {
    let l: Vec<&str> = host.split('.').collect();
    let n = l.len();
    if n < 2 || l.iter().any(|x| x.is_empty()) || matches!(l[n - 1], "arpa" | "local" | "lan" | "home" | "internal" | "localhost") {
        return String::new();
    }
    let keep = if let Some(s) = SHARED.iter().find(|s| host.strip_suffix(**s).is_some_and(|r| r.ends_with('.'))) {
        s.split('.').count() + 1
    } else if l[n - 1].len() == 2 && SECOND.contains(&l[n - 2]) {
        3
    } else {
        2
    };
    l[n.saturating_sub(keep)..].join(".")
}

/// Intervalle régulier entre des contacts, en secondes. Une seule longue pause est admise (téléphone en veille).
pub fn rhythm(times: &[u64]) -> Option<u64> {
    if times.len() < 9 {
        return None;
    }
    let gaps: Vec<u64> = times.windows(2).map(|w| w[1].saturating_sub(w[0])).collect();
    let median = |v: &[u64]| {
        let mut v = v.to_vec();
        v.sort_unstable();
        v[v.len() / 2]
    };
    let m = median(&gaps);
    let off: Vec<u64> = gaps.iter().map(|g| g.abs_diff(m)).collect();
    let near = off.iter().filter(|d| **d * 4 <= m).count();
    let far = gaps.iter().filter(|g| **g > 3 * m).count();
    ((60..=2 * 3600).contains(&m) && near * 5 >= gaps.len() * 4 && far <= 1 && median(&off) * 100 <= m * 12).then_some(m)
}

/// Ce que Nguba sait d'une application et d'un site qu'elle vient de contacter.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Habit {
    pub app: Actor,
    /// Droits sensibles accordés (clés de `behavior::rights`).
    pub rights: Vec<String>,
    /// Un navigateur va partout : il n'a pas d'habitudes.
    pub browser: bool,
    /// Application d'intelligence artificielle connue.
    pub assistant: bool,
    pub site: String,
    /// Secondes et jours d'activité de l'application relevés avant son premier contact avec ce site.
    pub known_for: u64,
    pub known_days: u32,
    /// Autres applications du téléphone qui contactent ce site.
    pub elsewhere: u32,
    /// Derniers contacts sans que l'application soit à l'écran, en secondes.
    pub background: Vec<u64>,
}

/// Droits qui permettent d'espionner : avec des envois réguliers, ils comptent double.
const WATCHING: &[&str] = &["accessibilite", "admin", "notifications", "clavier", "sms_defaut", "sms", "position_fond"];

pub fn is_new(known_for: u64, known_days: u32) -> bool {
    known_for >= LEARNING.0 && known_days >= LEARNING.1
}

pub fn judge(h: &Habit) -> Option<Verdict> {
    let a = &h.app;
    if h.site.is_empty() || a.system || a.trusted || h.browser || COMMON.contains(&h.site.as_str()) {
        return None;
    }
    let bad = a.bad();
    // Un site commun à plusieurs applications est presque toujours un service partagé.
    if h.elsewhere >= 2 && !bad {
        return None;
    }
    let new = is_new(h.known_for, h.known_days);
    let site = &h.site;
    if let Some(every) = rhythm(&h.background) {
        let every = if every < 5400 { format!("{} min", (every + 30) / 60) } else { format!("{} h", (every + 1800) / 3600) };
        let watching = a.external && WATCHING.iter().any(|w| h.rights.iter().any(|r| r == w));
        let level = if bad { "danger" } else if new || watching { "attention" } else { "info" };
        let why = if bad {
            " Nguba l'a jugée dangereuse ou suspecte : désinstallez-la."
        } else if new {
            " Elle ne contactait pas ce site avant. Une mise à jour peut l'expliquer, un espion aussi."
        } else if watching {
            " Elle vient d'ailleurs que d'un magasin et a des droits qui permettent de vous surveiller. Si vous ne la connaissez pas, désinstallez-la."
        } else {
            ""
        };
        let d = format!("Vers {site}, toutes les {every} environ, sans être à l'écran.{why}");
        return Some(verdict(level, format!("{} se connecte à intervalles réguliers", a.label), &d, &[a]));
    }
    if new && (bad || a.external || h.assistant) {
        let d = format!("Vers {site}, qu'elle ne contactait pas avant. Une mise à jour ou une nouvelle fonction peut l'expliquer.");
        return Some(verdict(if bad { "attention" } else { "info" }, format!("{} contacte un nouveau site", a.label), &d, &[a]));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every(s: u64, n: u64) -> Vec<u64> {
        (0..n).map(|i| 1_000_000 + i * s + i * 7 % 11).collect()
    }

    fn habit(external: bool, level: &str) -> Habit {
        let app = Actor { package: "x".into(), label: "Lampe".into(), external, level: level.into(), ..Default::default() };
        Habit { app, site: "collecte.example".into(), ..Default::default() }
    }

    #[test]
    fn sites_group_servers() {
        for (host, s) in [("a.b.exemple.com", "exemple.com"), ("exemple.com", "exemple.com"), ("www.banque.co.uk", "banque.co.uk"), ("x.impots.gouv.fr", "impots.gouv.fr"), ("api.free.fr", "free.fr"),
            ("a.pirate.web.app", "pirate.web.app"), ("pirate.duckdns.org", "pirate.duckdns.org"), ("duckdns.org", "duckdns.org"), ("t.co", "t.co"), ("imprimante.local", ""), ("4.3.2.1.in-addr.arpa", ""), ("box", ""), ("", "")] {
            assert_eq!(site(host), s, "{host}");
        }
    }

    #[test]
    fn rhythm_is_told_from_human_use() {
        assert!(rhythm(&every(900, 12)).is_some_and(|m| (880..=920).contains(&m)));
        assert_eq!(rhythm(&every(900, 8)), None);
        // Trop rapproché : c'est une page qui charge. Trop espacé : une tâche du jour.
        assert_eq!(rhythm(&every(20, 20)), None);
        assert_eq!(rhythm(&every(20_000, 20)), None);
        // Une nuit de veille au milieu ne cache pas le rythme.
        let mut pause = every(600, 12);
        pause.iter_mut().skip(6).for_each(|t| *t += 20_000);
        assert!(rhythm(&pause).is_some());
        assert_eq!(rhythm(&[0, 30, 45, 400, 410, 1500, 1520, 1600, 3000, 3005, 3100, 5000]), None);
        assert_eq!(rhythm(&[5; 12]), None);
    }

    #[test]
    fn one_sign_alone_does_not_alarm() {
        // Météo du magasin, toutes les 30 minutes : noté, sans prévenir.
        let v = judge(&Habit { background: every(1800, 12), ..habit(false, "sain") }).unwrap();
        assert_eq!((v.level, v.notify), ("info", false));
        assert!(v.detail.contains("toutes les 30 min environ"), "{}", v.detail);
        // Un nouveau site dans une application du magasin : rien.
        assert!(judge(&Habit { known_for: 30 * DAY, known_days: 20, ..habit(false, "sain") }).is_none());
        assert_eq!(judge(&Habit { known_for: 30 * DAY, known_days: 20, assistant: true, ..habit(false, "sain") }).unwrap().level, "info");
        // Pendant l'apprentissage, rien n'est nouveau.
        assert!(judge(&Habit { known_for: 2 * DAY, known_days: 2, ..habit(true, "sain") }).is_none());
        assert!(judge(&Habit { known_for: 30 * DAY, known_days: 2, ..habit(true, "sain") }).is_none());
    }

    #[test]
    fn signs_together_alarm() {
        let new = Habit { known_for: 30 * DAY, known_days: 20, background: every(900, 12), ..habit(false, "sain") };
        assert_eq!(judge(&new).unwrap().level, "attention");
        let spy = |rights: &[&str], external| judge(&Habit { rights: rights.iter().map(|r| r.to_string()).collect(), background: every(900, 12), ..habit(external, "sain") }).unwrap().level;
        assert_eq!(spy(&["notifications"], true), "attention");
        assert_eq!(spy(&["camera"], true), "info");
        assert_eq!(spy(&["notifications"], false), "info");
        assert_eq!(judge(&Habit { background: every(900, 12), ..habit(true, "suspect") }).unwrap().level, "danger");
    }

    #[test]
    fn normal_things_are_ignored() {
        let h = || Habit { known_for: 30 * DAY, known_days: 20, background: every(900, 12), ..habit(true, "sain") };
        assert!(judge(&Habit { site: "googleapis.com".into(), ..h() }).is_none());
        assert!(judge(&Habit { site: String::new(), ..h() }).is_none());
        assert!(judge(&Habit { browser: true, ..h() }).is_none());
        assert!(judge(&Habit { elsewhere: 2, ..h() }).is_none());
        let mut t = h();
        t.app.trusted = true;
        assert!(judge(&t).is_none());
        let mut s = h();
        s.app.system = true;
        assert!(judge(&s).is_none());
    }
}
