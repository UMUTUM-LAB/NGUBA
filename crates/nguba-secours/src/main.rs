//! `nguba-secours` : seul programme de la clé USB de secours.
//!
//! La clé démarre un petit Linux entièrement en mémoire. Le disque du PC est
//! lu sans y écrire ; il n'est ouvert en écriture qu'après l'accord de
//! l'utilisateur, le temps de mettre des fichiers en quarantaine.
//!
//! La clé n'a pas de réseau : rien ne sort du PC.

#[cfg(target_os = "linux")]
mod acl;
#[cfg(target_os = "linux")]
mod hive;
#[cfg(target_os = "linux")]
mod pc;
#[cfg(target_os = "linux")]
mod report;
#[cfg(target_os = "linux")]
mod scan;
#[cfg(target_os = "linux")]
mod sys;
#[cfg(target_os = "linux")]
mod ui;

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("nguba-secours fonctionne seulement sur la clé USB de secours.");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("nguba-secours {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    rescue::run();
}

#[cfg(target_os = "linux")]
mod rescue {
    use crate::acl::{self, Access};
    use crate::pc::{self, Kind, Volume};
    use crate::scan::{self, Finding, Progress, Trust};
    use crate::ui::{self, Key, Term, Ticker};
    use crate::{report, sys};
    use nguba_engine::{allow, bundle, quarantine::Quarantine, Engine};
    use nguba_offline::KeyScan;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const KEY_MOUNT: &str = "/cle";

    fn now() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    pub fn run() {
        let t = Term::open();
        let off = session(&t);
        t.wait(if off { "Arrêt" } else { "Redémarrage" }, "Vous pouvez retirer la clé USB.");
        std::thread::sleep(Duration::from_secs(2));
        sys::log("fin");
        sys::power(off);
    }

    /// Attend que les disques apparaissent (les clés et disques USB sont lents).
    fn wait_for_disks(t: &Term) -> Vec<sys::Partition> {
        t.wait("Recherche des disques", "Nguba cherche les disques de ce PC.");
        let (start, mut last, mut stable) = (Instant::now(), 0, 0);
        loop {
            let l = sys::partitions();
            stable = if l.len() == last { stable + 1 } else { 0 };
            last = l.len();
            let ready = l.iter().any(|p| p.kind.is_some()) && l.iter().any(|p| p.is_key);
            if (ready && stable >= 3) || start.elapsed() > Duration::from_secs(20) {
                return l;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn gb(n: u64) -> String {
        if n < 1_000_000_000 { format!("{} Mo", n / 1_000_000) } else { format!("{} Go", n / 1_000_000_000) }
    }

    /// Ouvre et monte (lecture seule) tout ce qui peut l'être.
    fn open_volumes(t: &Term, parts: &[sys::Partition], notes: &mut Vec<String>) -> Vec<Volume> {
        let mut out = Vec::new();
        for (i, p) in parts.iter().enumerate() {
            let mut device = p.device.clone();
            if p.kind == Some(Kind::BitLocker) {
                let name = format!("Un disque de {}", gb(p.size));
                let ids = sys::bitlocker_ids(&p.device);
                let mut error = String::new();
                loop {
                    sys::log("ecran bitlocker");
                    let Some(key) = t.recovery_key(&name, &ids, &error) else { break };
                    t.wait("Disque chiffré", "Ouverture du disque...");
                    match sys::bitlocker_open(&p.device, &format!("nguba{i}"), &key) {
                        Ok(d) => {
                            device = d;
                            break;
                        }
                        Err(e) => error = e,
                    }
                }
                if device == p.device {
                    notes.push(format!("{name}, chiffré par BitLocker, n'a pas été analysé (clé de récupération non donnée)."));
                    continue;
                }
            } else if p.kind.is_none() {
                continue;
            }
            let root = PathBuf::from(format!("/mnt/{i}"));
            match sys::mount(&device, &root, "ntfs3", false) {
                Ok(()) => out.push(Volume { root, device, size: p.size, mount_id: p.mount_id.clone(), letter: None, has_windows: false }),
                Err(e) => {
                    sys::log(&format!("montage {} : {e}", device.display()));
                    notes.push(format!("Un disque de {} n'a pas pu être lu ({e}).", gb(p.size)));
                }
            }
        }
        out
    }

    /// Règles les plus récentes parmi celles du programme, de la clé et du PC
    /// (signature vérifiée), plus la base communautaire du PC si elle est lisible.
    fn load_engine(key: &Path, data: Option<&Path>) -> Result<Engine, String> {
        let mut best = bundle::best(key);
        if let Some(b) = data.map(bundle::best).filter(|b| b.version > best.version) {
            best = b;
        }
        if let Some(d) = data {
            let mut more = best.clone();
            more.files.extend(nguba_engine::sources::installed_files(d));
            if let Ok(e) = Engine::from_bundle(&more, None) {
                return Ok(e);
            }
        }
        Engine::from_bundle(&best, None).map_err(|e| e.to_string())
    }

    fn describe(v: &Volume) -> String {
        let name = v.letter.map(|l| format!("{l}:")).unwrap_or_else(|| "sans lettre".into());
        format!("{name}  {}{}", gb(v.size), if v.has_windows { "  (Windows)" } else { "" })
    }

    fn session(t: &Term) -> bool {
        let parts = wait_for_disks(t);
        let key_mounted = parts.iter().find(|p| p.is_key).is_some_and(|k| sys::mount(&k.device, Path::new(KEY_MOUNT), "vfat", true).is_ok());
        let mut notes = Vec::new();
        let mut volumes = open_volumes(t, &parts, &mut notes);
        let hive = pc::assign_letters(&mut volumes);
        // Heure locale lue par Linux comme heure universelle : corrigée pour les dates du bilan.
        let shift = hive.as_ref().map(pc::clock_shift).unwrap_or(0);
        sys::shift_clock(shift);
        volumes.sort_by_key(|v| (!v.has_windows, v.letter.unwrap_or('~')));

        if volumes.is_empty() {
            sys::log("ecran aucun-disque");
            let why = if notes.is_empty() {
                "Nguba ne voit aucun disque Windows sur ce PC.\n\nSur certains PC, le disque est caché par un réglage du BIOS nommé « RAID », « Intel RST » ou « VMD ». Le changer peut empêcher Windows de démarrer : demandez de l'aide avant d'y toucher.".to_string()
            } else {
                notes.join("\n")
            };
            return t.menu("Aucun disque à analyser", &why, &[("Redémarrer", ""), ("Éteindre", "")], false) == Some(1);
        }

        let system = volumes.iter().find(|v| v.has_windows).cloned();
        let list = volumes.iter().map(|v| format!("  {}", describe(v))).collect::<Vec<_>>().join("\n");
        let intro = format!("Windows est arrêté : un virus de ce PC ne peut ni se cacher ni se défendre.\n\nDisques trouvés :\n{list}\n{}", notes.join("\n"));
        sys::log(&format!("ecran accueil volumes={}", volumes.len()));
        let full = match t.menu(
            "Analyser ce PC",
            &intro,
            &[
                ("Analyse ciblée", "Programmes, pilotes, Windows et dossiers des utilisateurs. Conseillée pour commencer."),
                ("Analyse complète", "Tous les fichiers de tous les disques. Peut durer plusieurs heures."),
                ("Redémarrer sans analyser", ""),
                ("Éteindre", ""),
            ],
            false,
        ) {
            Some(0) => false,
            Some(1) => true,
            n => return n == Some(3),
        };

        t.wait("Préparation", "Chargement des règles de détection...");
        let data = system.as_ref().and_then(|v| pc::find(&v.root, "ProgramData/Nguba"));
        let engine = match load_engine(&Path::new(KEY_MOUNT).join("nguba"), data.as_deref()) {
            Ok(e) => e,
            Err(e) => {
                t.message("Règles illisibles", &format!("L'analyse est impossible : {e}"));
                return false;
            }
        };
        let list = data.as_deref().map(allow::list).unwrap_or_default();
        let allowed = |h: &str| allow::is_own_program(h) || list.iter().any(|a| a.sha256.eq_ignore_ascii_case(h));

        // --- analyse ---
        let start = Instant::now();
        let cancel = AtomicBool::new(false);
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).min((sys::memory_mb() / 600).max(1) as usize);
        let (mut p, mut tick, mut findings) = (Progress::default(), Ticker::new(), Vec::<Finding>::new());
        let scanner = scan::Scanner { engine: &engine, threads, cancel: &cancel, allowed: &allowed };
        sys::log("ecran analyse");
        for (n, v) in volumes.iter().enumerate() {
            let targets = if full { vec![v.root.clone()] } else { scan::targeted(v) };
            let title = format!("Analyse du disque {} ({} sur {})", describe(v).split("  ").next().unwrap_or_default(), n + 1, volumes.len());
            findings.extend(scan::volume(&scanner, v, &targets, &mut p, |p| {
                if !tick.due() {
                    return;
                }
                if t.keys().contains(&Key::Esc) {
                    cancel.store(true, Ordering::Relaxed);
                }
                let w = t.size().0 - 6;
                let color = if p.threats > 0 { ui::RED } else { ui::GREEN };
                let body = vec![
                    format!("  Fichiers analysés   {}{}", ui::BOLD, p.scanned),
                    format!("  Menaces trouvées    {color}{}", p.threats),
                    format!("  Temps écoulé        {}", ui::duration(start.elapsed().as_secs())),
                    String::new(),
                    format!("  {}{}", ui::DIM, ui::shorten(&p.current, w)),
                ];
                t.draw(&title, &body, "Échap : arrêter l'analyse et voir ce qui a été trouvé");
            }));
            if cancel.load(Ordering::Relaxed) {
                break;
            }
        }
        let libraries: Vec<_> = volumes.iter().filter(|v| v.has_windows).flat_map(|v| pc::hidden_libraries(&pc::startup_commands(&v.root))).collect();
        let hidden = scan::hidden(&volumes, &libraries, &findings, &allowed);
        findings.extend(hidden);
        findings.sort_by_key(|f| (f.trust != Trust::Threat, f.trust != Trust::Doubt, f.shown.clone()));
        let complete = !cancel.load(Ordering::Relaxed);

        // --- choix et quarantaine ---
        if !findings.is_empty() {
            let rows: Vec<_> = findings
                .iter()
                .map(|f| {
                    let note = match f.trust {
                        Trust::Threat => "",
                        Trust::Doubt => "Doute : à vérifier. ",
                        Trust::Allowed => "Autorisé par vous. ",
                        Trust::System => "Composant de Windows, ne peut pas être enlevé ici. ",
                        Trust::NoLetter => "Disque sans lettre, ne peut pas être enlevé ici. ",
                    };
                    (f.shown.clone(), format!("{note}{}", f.reason()), f.trust.removable())
                })
                .collect();
            let mut on: Vec<bool> = findings.iter().map(|f| f.trust == Trust::Threat).collect();
            sys::log(&format!("ecran resultats trouves={}", findings.len()));
            let go = t.checklist(
                "Éléments trouvés",
                "Les menaces sûres sont déjà cochées. La quarantaine est récupérable depuis Nguba, dans Windows.",
                &rows,
                &mut on,
            );
            let n = on.iter().filter(|x| **x).count();
            if go && n > 0 {
                sys::log("ecran confirmation");
                let q = format!("{n} fichier(s) vont être retirés de leur place et enfermés dans la quarantaine de Nguba.");
                if t.menu("Mettre en quarantaine ?", &q, &[("Mettre en quarantaine", ""), ("Ne rien enlever", "")], true) == Some(0) {
                    t.wait("Quarantaine", "Mise en quarantaine...");
                    if let Err(e) = isolate(&mut volumes, system.as_ref(), &mut findings, &on) {
                        sys::log(&format!("quarantaine refusee : {e}"));
                        t.message("Rien n'a été enlevé", &e);
                        notes.push(e);
                    }
                }
            }
        }

        // --- bilan ---
        let summary = KeyScan {
            finished: now(),
            version: env!("CARGO_PKG_VERSION").into(),
            complete,
            scanned: p.scanned,
            errors: p.errors,
            threats: findings.iter().filter(|f| f.trust != Trust::Allowed).count() as u64,
            quarantined: findings.iter().filter(|f| f.quarantine_id.is_some()).count() as u64,
            seconds: start.elapsed().as_secs(),
        };
        if let Some(v) = &system {
            if let Err(e) = tell_windows(v, &summary, &findings) {
                sys::log(&format!("bilan sur le PC : {e}"));
            }
        }
        let when = report::date(summary.finished, -shift);
        let mut saved = "Le rapport n'a pas pu être écrit sur la clé.".to_string();
        if key_mounted {
            let dir = Path::new(KEY_MOUNT).join("rapports");
            let name = format!("nguba-{}.txt", when.replace([' ', ':'], "-"));
            let text = report::text(&when, &summary, &p, &volumes.iter().map(describe).collect::<Vec<_>>(), &findings, &notes);
            // Marque d'ordre des octets : le Bloc-notes affiche ainsi les accents.
            if std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(dir.join(&name), format!("\u{feff}{text}"))).is_ok() {
                saved = format!("Rapport écrit sur la clé : rapports\\{name}");
            }
        }
        for v in &volumes {
            let _ = sys::umount(&v.root);
        }
        let _ = sys::umount(Path::new(KEY_MOUNT));
        sys::sync();
        sys::log(&format!("ecran bilan scannes={} trouves={} quarantaine={}", summary.scanned, findings.len(), summary.quarantined));

        let left = findings.iter().filter(|f| f.quarantine_id.is_none() && matches!(f.trust, Trust::Threat | Trust::System | Trust::NoLetter)).count();
        let (title, mut text) = match (complete, findings.len()) {
            (true, 0) => ("Aucune menace trouvée".to_string(), "Nguba n'a rien reconnu de dangereux sur les fichiers analysés.".to_string()),
            (false, 0) => ("Analyse arrêtée".into(), "Rien trouvé dans la partie analysée, mais l'analyse n'est pas complète.".into()),
            (_, n) => (format!("{n} élément(s) trouvé(s), {} en quarantaine", summary.quarantined), if left > 0 { format!("{left} menace(s) restent sur le disque : le rapport dit lesquelles et pourquoi.") } else { "Dans Windows, changez vos mots de passe importants : le virus a pu les lire avant.".into() }),
        };
        text += &format!("\n\n{} fichiers analysés en {}.\n{saved}", summary.scanned, ui::duration(summary.seconds));
        t.menu(&title, &text, &[("Redémarrer dans Windows", "Retirez la clé quand l'écran s'éteint."), ("Éteindre", "")], false) == Some(1)
    }

    /// Démonte puis remonte un volume en écriture.
    fn writable(v: &Volume) -> Result<(), String> {
        sys::umount(&v.root).map_err(|e| format!("Le disque est occupé ({e})."))?;
        if let Err(e) = sys::mount(&v.device, &v.root, "ntfs3", true) {
            sys::log(&format!("ecriture {} : {e}", v.device.display()));
            let _ = sys::mount(&v.device, &v.root, "ntfs3", false);
            return Err("Windows n'a pas été arrêté proprement : écrire sur ce disque pourrait l'abîmer. Redémarrez Windows, laissez-le finir, puis choisissez « Redémarrer » (et non « Arrêter ») et revenez sur cette clé.".into());
        }
        Ok(())
    }

    fn read_only(v: &Volume) {
        sys::sync();
        if sys::umount(&v.root).is_ok() {
            let _ = sys::mount(&v.device, &v.root, "ntfs3", false);
        }
    }

    const ASLEEP: &str = "Windows est en veille prolongée ou en « démarrage rapide » : écrire sur le disque maintenant pourrait l'abîmer. Redémarrez Windows, choisissez « Redémarrer » (et non « Arrêter »), puis revenez sur cette clé.";

    fn isolate(volumes: &mut [Volume], system: Option<&Volume>, findings: &mut [Finding], on: &[bool]) -> Result<(), String> {
        let home = system.ok_or("Aucun Windows sur ce PC pour garder la quarantaine : rien n'a été enlevé.")?;
        if volumes.iter().any(|v| pc::hibernated(&v.root)) {
            return Err(ASLEEP.into());
        }
        let used: Vec<Volume> = volumes
            .iter()
            .filter(|v| v.root == home.root || findings.iter().zip(on).any(|(f, on)| *on && f.path.starts_with(&v.root)))
            .cloned()
            .collect();
        for (i, v) in used.iter().enumerate() {
            if let Err(e) = writable(v) {
                used[..i].iter().for_each(read_only);
                return Err(e);
            }
        }
        let res = (|| {
            let dir = ensure_folder(&ensure_folder(&home.root, "ProgramData")?, "Nguba")?;
            let dir = ensure_folder(&dir, "Quarantine")?;
            let q = Quarantine::open(&dir).map_err(|e| e.to_string())?;
            for (f, _) in findings.iter_mut().zip(on).filter(|(f, on)| **on && f.trust.removable()) {
                match q.add_as(&f.path, PathBuf::from(&f.shown), &f.detections) {
                    Ok(e) => {
                        for (ext, a) in [("bin", Access::Private), ("json", Access::Readable)] {
                            if let Err(e) = acl::apply(&dir.join(format!("{}.{ext}", e.id)), a) {
                                sys::log(&format!("droits {ext} : {e}"));
                            }
                        }
                        f.quarantine_id = Some(e.id);
                    }
                    Err(e) => f.error = Some(e.to_string()),
                }
            }
            Ok(())
        })();
        used.iter().for_each(read_only);
        res
    }

    /// Sous-dossier existant (casse de Windows respectée), ou créé avec les bons droits.
    fn ensure_folder(parent: &Path, name: &str) -> Result<PathBuf, String> {
        if let Some(p) = pc::find(parent, name) {
            return if p.is_dir() { Ok(p) } else { Err(format!("{name} n'est pas un dossier normal : quarantaine refusée.")) };
        }
        let p = parent.join(name);
        std::fs::create_dir(&p).map_err(|e| format!("création de {name} : {e}"))?;
        acl::apply(&p, Access::Folder).map_err(|e| format!("droits de {name} : {e}"))?;
        Ok(p)
    }

    /// Bilan et journal lus par Nguba au retour dans Windows. Sans Nguba sur le
    /// PC, ou si le disque ne peut pas être écrit, seul le rapport de la clé reste.
    fn tell_windows(v: &Volume, s: &KeyScan, findings: &[Finding]) -> Result<(), String> {
        if pc::find(&v.root, "ProgramData/Nguba").is_none() || pc::hibernated(&v.root) {
            return Ok(());
        }
        writable(v)?;
        let res = (|| {
            use std::io::Write;
            let dir = pc::find(&v.root, "ProgramData/Nguba").ok_or("dossier de Nguba introuvable")?;
            let mut st = nguba_offline::load_state(&dir);
            st.key_scan = Some(s.clone());
            nguba_offline::save_state(&dir, &st)?;
            acl::apply(&nguba_offline::state_path(&dir), Access::Readable).map_err(|e| e.to_string())?;
            if let Some(log) = pc::find(&dir, "events.jsonl").filter(|p| p.is_file()) {
                let mut f = std::fs::OpenOptions::new().append(true).open(log).map_err(|e| e.to_string())?;
                f.write_all(report::events(s.finished, s, findings).as_bytes()).map_err(|e| e.to_string())?;
            }
            Ok(())
        })();
        read_only(v);
        res
    }
}
