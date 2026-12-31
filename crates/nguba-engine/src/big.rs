//! Gros fichiers : au-delà de la taille lue d'un bloc
//! ([`crate::Engine::set_max_file_size`]), le contenu est lu par morceaux, sans
//! jamais tenir en entier en mémoire.
//!
//! Des virus se cachent dans des fichiers énormes pour que les antivirus les
//! sautent : un petit programme suivi de centaines de Mo de vide. Règles :
//! - programme, installateur, script, archive, image disque : lu en entier ;
//! - vidéo, musique, photo : contrôle rapide du début et de la fin, après avoir
//!   vérifié sur le contenu (et non sur le nom) que c'en est bien une ;
//! - autre fichier : lu en entier jusqu'à 1 Go, contrôle rapide au-delà ;
//! - le remplissage (blocs qui répètent le même motif) est retiré avant
//!   l'analyse : le programme retrouve sa forme d'origine sous les règles ;
//! - ce qui n'a pas été lu en entier est toujours annoncé ([`Coverage`]).

use crate::{Detection, EngineError};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// Part d'un fichier réellement lue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    #[default]
    Full,
    /// Contrôle rapide : le début et la fin.
    Quick,
    /// Plus long que ce que Nguba accepte de lire, ou règles interrompues.
    Partial,
}

impl Coverage {
    pub fn is_full(&self) -> bool {
        *self == Self::Full
    }
}

/// Nature d'un gros fichier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Se lance : programme, installateur, script.
    Program,
    /// Contient d'autres fichiers : archive, image disque.
    Container,
    Media,
    Other,
}

const MIB: u64 = 1 << 20;
/// Unité de lecture, et unité de détection du remplissage.
const READ: usize = 1 << 20;
const BLOCK: usize = 64 << 10;

/// Tailles, réglables pour les tests.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Morceau présenté aux règles, et part commune à deux morceaux voisins.
    pub window: usize,
    pub overlap: usize,
    /// Début et fin lus par le contrôle rapide.
    pub edge: usize,
    /// Lecture au plus : ce qui se lance ou contient des fichiers, puis le reste.
    pub code: u64,
    pub other: u64,
}

impl Default for Limits {
    fn default() -> Self {
        let window = if cfg!(target_pointer_width = "64") { 64 << 20 } else { 16 << 20 };
        Self { window, overlap: 1 << 20, edge: 4 << 20, code: 8192 * MIB, other: 1024 * MIB }
    }
}

const PROGRAM_EXTS: &[&str] = &[
    "exe", "dll", "scr", "com", "pif", "cpl", "sys", "drv", "ocx", "efi", "msi", "msp", "mst", "msix", "msixbundle", "appx", "appxbundle", "bat", "cmd", "ps1",
    "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "lnk", "reg", "chm", "py", "sh", "apk", "apks", "xapk", "apkm", "dex", "so", "run", "appimage", "deb", "rpm",
];
const CONTAINER_EXTS: &[&str] = &[
    "zip", "7z", "rar", "cab", "tar", "gz", "tgz", "bz2", "xz", "zst", "lzh", "arj", "ace", "iso", "img", "vhd", "vhdx", "vmdk", "vdi", "wim", "esd", "dmg", "udf",
];

fn at(head: &[u8], off: usize, magic: &[u8]) -> bool {
    head.get(off..off + magic.len()) == Some(magic)
}

/// Nature d'un fichier. Le contenu passe avant le nom : un programme renommé en
/// `film.mp4` reste un programme.
pub fn kind(path: &Path, head: &[u8]) -> Kind {
    let starts = |l: &[&[u8]]| l.iter().any(|m| head.starts_with(m));
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    // MZ, ELF, DEX, Mach-O, script Unix, document composé (MSI).
    if starts(&[b"MZ", b"\x7fELF", b"dex\n", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"#!", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"]) {
        return Kind::Program;
    }
    if PROGRAM_EXTS.contains(&ext.as_str()) {
        return Kind::Program;
    }
    if CONTAINER_EXTS.contains(&ext.as_str())
        || starts(&[b"PK\x03\x04", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"MSCF", b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"\x28\xb5\x2f\xfd", b"vhdxfile", b"KDMV", b"conectix", b"MSWIM\0"])
        || at(head, 257, b"ustar")
        || at(head, 0x8001, b"CD001")
    {
        return Kind::Container;
    }
    let riff = head.starts_with(b"RIFF") && (at(head, 8, b"AVI ") || at(head, 8, b"WAVE") || at(head, 8, b"WEBP"));
    let stream = [0usize, 188, 376, 564].iter().all(|&o| at(head, o, b"\x47"));
    if riff
        || stream
        || at(head, 4, b"ftyp")
        || starts(&[
            b"\x1a\x45\xdf\xa3", b"ID3", b"\xff\xfb", b"\xff\xf3", b"fLaC", b"OggS", b"\x00\x00\x01\xba", b"\x00\x00\x01\xb3", b"\x30\x26\xb2\x75\x8e\x66\xcf\x11", b"FLV\x01",
            b"\xff\xd8\xff", b"\x89PNG\r\n", b"II*\0", b"MM\0*", b"8BPS",
        ])
    {
        return Kind::Media;
    }
    Kind::Other
}

/// Le fichier contient-il d'autres fichiers (archive, image disque) ou des données ?
/// L'isoler priverait l'utilisateur de tout ce qu'il contient.
pub fn holds_other_files(path: &Path) -> bool {
    File::open(path).and_then(|mut f| read_up_to(&mut f, BLOCK)).is_ok_and(|h| kind(path, &h) != Kind::Program)
}

fn read_up_to(f: &mut impl Read, n: usize) -> io::Result<Vec<u8>> {
    let mut v = Vec::with_capacity(n);
    f.take(n as u64).read_to_end(&mut v)?;
    Ok(v)
}

/// Longueur du motif si le bloc n'est que du remplissage : un même motif court
/// répété d'un bout à l'autre.
fn padding(b: &[u8]) -> Option<usize> {
    // Seul le dernier bloc d'un fichier peut être plus court.
    if b.len() < 64 {
        return None;
    }
    // La plupart des blocs sont écartés ici, en comparant quelques octets.
    let start = &b[..32];
    let period = (1..=1024.min(b.len() - 32)).find(|&p| &b[p..p + 32] == start)?;
    (b[period..] == b[..b.len() - period]).then_some(period)
}

/// Ajoute un bloc à `out`, sauf si c'est du remplissage que l'on peut retirer
/// (`drop`) : le début du même remplissage, resté dans `out`, part avec lui.
/// Renvoie le nombre d'octets retirés.
fn push(out: &mut Vec<u8>, b: &[u8], drop: bool) -> usize {
    let Some(period) = padding(b).filter(|_| drop) else {
        out.extend_from_slice(b);
        return 0;
    };
    let same = out.iter().rev().zip(b[..period].iter().rev().cycle()).take_while(|(x, y)| x == y).count();
    out.truncate(out.len() - same);
    b.len() + same
}

/// Position dans le fichier de la dernière section d'un programme Windows. Le
/// remplissage n'est retiré qu'après elle : les positions qui précèdent, dont
/// dépend la lecture du programme, restent justes.
fn last_section(head: &[u8]) -> Option<u64> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(head.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_le_bytes(head.get(o..o + 4)?.try_into().ok()?));
    if !head.starts_with(b"MZ") {
        return None;
    }
    let pe = u32_at(0x3c)? as usize;
    if !at(head, pe, b"PE\0\0") {
        return None;
    }
    let table = pe + 24 + u16_at(pe + 20)? as usize;
    (0..u16_at(pe + 6)? as usize)
        .filter_map(|i| {
            let s = table + i * 40;
            (u32_at(s + 16)? > 0).then_some(u32_at(s + 20)? as u64)
        })
        .max()
}

pub(crate) struct Outcome {
    pub size: u64,
    /// Absente si le fichier n'a pas été lu en entier.
    pub sha256: Option<[u8; 32]>,
    pub detections: Vec<Detection>,
    pub coverage: Coverage,
}

/// Analyse un gros fichier. `scan` applique les règles à un morceau. `None` si
/// `cancel` est passé à vrai.
pub(crate) fn scan(path: &Path, limits: &Limits, cancel: &AtomicBool, scan: impl Fn(&[u8]) -> Result<Vec<Detection>, EngineError>) -> io::Result<Option<Outcome>> {
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    let head = read_up_to(&mut f, BLOCK)?;
    let kind = kind(path, &head);
    let limit = if matches!(kind, Kind::Program | Kind::Container) { limits.code } else { limits.other };
    let mut out = Outcome { size, sha256: None, detections: vec![], coverage: Coverage::Full };
    let run = |data: &[u8], out: &mut Outcome| match scan(data) {
        Ok(found) => {
            for d in found {
                if !out.detections.iter().any(|x| x.rule == d.rule && x.namespace == d.namespace) {
                    out.detections.push(d);
                }
            }
        }
        // Règles interrompues sur ce morceau : les autres sont quand même lus.
        Err(_) => out.coverage = Coverage::Partial,
    };

    if kind == Kind::Media || (kind == Kind::Other && size > limit) {
        out.coverage = Coverage::Quick;
        f.seek(SeekFrom::Start(0))?;
        let mut data = read_up_to(&mut f, limits.edge)?;
        f.seek(SeekFrom::Start(size.saturating_sub(limits.edge as u64).max(data.len() as u64)))?;
        data.extend(read_up_to(&mut f, limits.edge)?);
        run(&data, &mut out);
        // Empreinte seulement si elle sert : elle demande de tout lire.
        if !out.detections.is_empty() {
            f.seek(SeekFrom::Start(0))?;
            let Some(h) = hash(&mut f, cancel)? else { return Ok(None) };
            out.sha256 = Some(h);
        }
        return Ok(Some(out));
    }

    f.seek(SeekFrom::Start(0))?;
    let keep = last_section(&head).unwrap_or(0);
    // Un morceau n'est analysé que s'il en reste au moins une moitié derrière
    // lui : le dernier n'est jamais un petit bout, que des règles prévues pour
    // de petits fichiers prendraient pour un fichier entier.
    let full = limits.window + limits.window / 2;
    let mut window: Vec<u8> = Vec::with_capacity(full + READ);
    let mut buf = vec![0u8; READ];
    let (mut hasher, mut pos, mut first) = (Sha256::new(), 0u64, true);
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let n = read_block(&mut f, &mut buf)?;
        hasher.update(&buf[..n]);
        for b in buf[..n].chunks(BLOCK) {
            push(&mut window, b, !first || pos >= keep);
            pos += b.len() as u64;
        }
        let end = n < READ;
        if end || pos >= limit {
            run(&window, &mut out);
            if end {
                out.size = pos;
                out.sha256 = Some(hasher.finalize().into());
            } else {
                out.coverage = Coverage::Partial;
            }
            return Ok(Some(out));
        }
        if window.len() >= full {
            run(&window[..limits.window], &mut out);
            window.drain(..limits.window - limits.overlap);
            first = false;
        }
    }
}

fn read_block(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn hash(f: &mut File, cancel: &AtomicBool) -> io::Result<Option<[u8; 32]>> {
    let (mut h, mut buf) = (Sha256::new(), vec![0u8; READ]);
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        match read_block(f, &mut buf)? {
            0 => return Ok(Some(h.finalize().into())),
            n => h.update(&buf[..n]),
        }
    }
}

/// Programme Windows débarrassé de son remplissage.
pub(crate) struct Deflated {
    pub data: Vec<u8>,
    /// Octets de remplissage retirés.
    pub removed: u64,
    /// Empreinte du fichier entier.
    pub sha256: String,
}

/// Retire le remplissage d'un programme gonflé. `None` si le fichier n'est pas un
/// programme Windows, s'il n'est pas fait surtout de remplissage, ou s'il
/// dépasse encore `max` octets une fois dégonflé.
pub(crate) fn deflate(path: &Path, max: usize) -> io::Result<Option<Deflated>> {
    let mut f = File::open(path)?;
    let head = read_up_to(&mut f, BLOCK)?;
    let Some(keep) = last_section(&head) else { return Ok(None) };
    f.seek(SeekFrom::Start(0))?;
    let (mut data, mut removed, mut pos, mut h, mut buf) = (Vec::new(), 0u64, 0u64, Sha256::new(), vec![0u8; READ]);
    loop {
        let n = read_block(&mut f, &mut buf)?;
        h.update(&buf[..n]);
        for b in buf[..n].chunks(BLOCK) {
            removed += push(&mut data, b, pos >= keep) as u64;
            if data.len() > max {
                return Ok(None);
            }
            pos += b.len() as u64;
        }
        if n < READ {
            break;
        }
    }
    Ok((removed > pos / 2).then(|| Deflated { data, removed, sha256: hex::encode(h.finalize()) }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cache::VerdictCache, risk::synthetic_pe, test_support::eicar, Engine, ScanEvent};
    use std::io::Write;
    use std::path::PathBuf;

    const KIB: usize = 1024;

    /// Moteur dont les « gros » fichiers commencent à 256 Kio.
    fn engine() -> Engine {
        let mut e = Engine::new().unwrap();
        small_limits(&mut e);
        e
    }

    fn small_limits(e: &mut Engine) {
        e.set_max_file_size(256 << 10);
        e.big = Limits { window: 2 << 20, overlap: 128 * KIB, edge: 128 * KIB, code: 12 * MIB, other: 6 * MIB };
    }

    /// Octets sans répétition, toujours les mêmes.
    fn noise(n: usize) -> Vec<u8> {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn put(dir: &Path, name: &str, parts: &[&[u8]]) -> PathBuf {
        let p = dir.join(name);
        let mut f = File::create(&p).unwrap();
        parts.iter().for_each(|b| f.write_all(b).unwrap());
        p
    }

    fn report(e: &Engine, p: &Path) -> crate::FileReport {
        match e.scan_file(p) {
            ScanEvent::Scanned(r) => r,
            x => panic!("{x:?}"),
        }
    }

    #[test]
    fn content_decides_before_the_name() {
        let k = |n: &str, h: &[u8]| kind(Path::new(n), h);
        assert_eq!(k("film.mp4", b"MZ\x90\0"), Kind::Program);
        assert_eq!(k("film.mp4", b"\0\0\0\x20ftypisom"), Kind::Media);
        assert_eq!(k("film.mp4", b"n'importe quoi"), Kind::Other);
        assert_eq!(k("a.exe", b"\0\0\0\x20ftypisom"), Kind::Program);
        assert_eq!(k("photo.jpg", b"PK\x03\x04"), Kind::Container);
        assert_eq!(k("windows.ISO", b""), Kind::Container);
    }

    /// Le virus est trouvé partout : au milieu, à cheval sur deux morceaux, à la fin.
    #[test]
    fn a_big_program_is_read_to_the_end() {
        let d = tempfile::tempdir().unwrap();
        let filler = noise(5 << 20);
        let rules = tempfile::tempdir().unwrap();
        std::fs::write(rules.path().join("t.yar"), r#"rule Marque { strings: $a = "NGUBA-MARQUE-DE-TEST" condition: $a }"#).unwrap();
        let mut e = Engine::with_extra_rules(Some(rules.path())).unwrap();
        small_limits(&mut e);
        let mark = b"NGUBA-MARQUE-DE-TEST";
        for at in [0, 700_000, (2 << 20) - 10, (4 << 20) - 128 * KIB - 7, filler.len()] {
            let p = put(d.path(), "gros.exe", &[&filler[..at], mark, &filler[at..]]);
            let r = report(&e, &p);
            assert_eq!(r.detections.iter().map(|d| d.rule.as_str()).collect::<Vec<_>>(), ["Marque"], "position {at}");
            assert!(r.coverage.is_full());
            assert_eq!(r.sha256, crate::sha256_hex(&std::fs::read(&p).unwrap()));
            assert_eq!(r.size, filler.len() as u64 + 20);
        }
    }

    /// Faux virus suivi de vide : même verdict que sans le vide.
    #[test]
    fn padding_does_not_hide_a_virus() {
        let (d, e) = (tempfile::tempdir().unwrap(), engine());
        for (i, pad) in [vec![0u8; 4 << 20], b"0123".repeat(1 << 20), vec![0x90; 3 << 20]].iter().enumerate() {
            let p = put(d.path(), &format!("facture{i}.com"), &[&eicar(), pad]);
            let r = report(&e, &p);
            // EICAR n'est reconnu que dans un petit fichier : le vide doit donc être retiré.
            assert_eq!(r.detections[0].rule, "EICAR_Test_File");
            assert_eq!(r.sha256, crate::sha256_hex(&std::fs::read(&p).unwrap()));
        }
        assert_eq!((padding(&vec![0; BLOCK]), padding(&b"0123".repeat(BLOCK / 4))), (Some(1), Some(4)));
        assert_eq!((padding(&noise(BLOCK)), padding(&[0; 10])), (None, None));
    }

    #[test]
    fn a_film_gets_a_quick_check_and_says_so() {
        let (d, mut e) = (tempfile::tempdir().unwrap(), engine());
        let cache = VerdictCache::in_memory(e.fingerprint());
        e.set_cache(Some(std::sync::Arc::new(cache)));
        let filler = noise(3 << 20);
        let film = put(d.path(), "film.mp4", &[b"\0\0\0\x20ftypisom", &filler]);
        for _ in 0..2 {
            let r = report(&e, &film);
            assert_eq!((r.coverage, r.cached, r.sha256.as_str()), (Coverage::Quick, false, ""));
        }
        // Données inconnues : entières jusqu'à la limite, puis contrôle rapide.
        let small = put(d.path(), "a.dat", &[&filler]);
        assert_eq!(report(&e, &small).coverage, Coverage::Full);
        assert!(report(&e, &small).cached);
        let big = put(d.path(), "b.dat", &[&filler, &filler, &filler]);
        assert_eq!(report(&e, &big).coverage, Coverage::Quick);
        // Programme trop long : lu en partie, jamais retenu comme sain.
        let huge = put(d.path(), "c.exe", &[&filler, &filler, &filler, &filler, &filler]);
        for _ in 0..2 {
            let r = report(&e, &huge);
            assert_eq!((r.coverage, r.cached), (Coverage::Partial, false));
        }
    }

    #[test]
    fn a_stopped_scan_leaves_the_file_at_once() {
        let (d, e) = (tempfile::tempdir().unwrap(), engine());
        let p = put(d.path(), "a.exe", &[&noise(1 << 20)]);
        assert!(scan(&p, &e.big, &AtomicBool::new(true), |_| Ok(vec![])).unwrap().is_none());
    }

    /// Un programme gonflé garde son score, avec l'empreinte du vrai fichier.
    #[test]
    fn inflated_program_is_deflated_for_the_risk_score() {
        let d = tempfile::tempdir().unwrap();
        let pe = synthetic_pe(b".text\0\0\0", &noise(200 * KIB), &[]);
        let p = put(d.path(), "a.exe", &[&pe, &vec![0u8; 2 << 20]]);
        let x = deflate(&p, 1 << 20).unwrap().unwrap();
        assert!(x.data.starts_with(&pe) && x.data.len() < pe.len() + 2 * BLOCK && x.removed > (1 << 20));
        assert_eq!(x.sha256, crate::sha256_hex(&std::fs::read(&p).unwrap()));
        let honest = put(d.path(), "b.exe", &[&pe, &noise(2 << 20)]);
        assert!(deflate(&honest, 8 << 20).unwrap().is_none());
    }
}
