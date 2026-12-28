//! Écrans en mode texte de la clé de secours.
//!
//! La police de la console Linux ne connaît que le jeu CP437 : pas de `À`, `È`,
//! `Ê`, ni d'apostrophe courbe dans les textes affichés.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Key {
    Up,
    Down,
    PageUp,
    PageDown,
    Enter,
    Esc,
    Space,
    Tab,
    Backspace,
    Char(char),
}

/// Touches lues dans un tampon brut. Une séquence coupée (`ESC` seul) vaut Échap.
pub fn decode(b: &[u8]) -> Vec<Key> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let rest = &b[i..];
        let seqs: [(&[u8], Option<Key>); 6] = [
            (b"\x1b[A", Some(Key::Up)),
            (b"\x1b[B", Some(Key::Down)),
            (b"\x1b[5~", Some(Key::PageUp)),
            (b"\x1b[6~", Some(Key::PageDown)),
            (b"\x1bOA", Some(Key::Up)),
            (b"\x1bOB", Some(Key::Down)),
        ];
        if let Some((s, k)) = seqs.iter().find(|(s, _)| rest.starts_with(s)) {
            out.extend(*k);
            i += s.len();
            continue;
        }
        if rest.starts_with(b"\x1b[") {
            // Autre touche spéciale : ignorée jusqu'à sa lettre finale.
            i += 2;
            while i < b.len() && !(0x40..=0x7E).contains(&b[i]) {
                i += 1;
            }
            i += 1;
            continue;
        }
        i += 1;
        match rest[0] {
            b'\r' | b'\n' => out.push(Key::Enter),
            0x1b => out.push(Key::Esc),
            b' ' => out.push(Key::Space),
            b'\t' => out.push(Key::Tab),
            0x7F | 8 => out.push(Key::Backspace),
            c @ 0x21..=0x7E => out.push(Key::Char(c as char)),
            _ => {}
        }
    }
    out
}

/// Coupe un texte en lignes d'au plus `w` caractères, aux espaces.
pub fn wrap(text: &str, w: usize) -> Vec<String> {
    let w = w.max(10);
    let mut out = Vec::new();
    for para in text.split('\n') {
        let mut line = String::new();
        for word in para.split(' ') {
            let mut word: Vec<char> = word.chars().collect();
            let used = line.chars().count();
            if used > 0 && used + 1 + word.len() > w {
                out.push(std::mem::take(&mut line));
            } else if used > 0 {
                line.push(' ');
            }
            // Mot plus long que l'écran (chemin de fichier) : coupé.
            while word.len() > w {
                let tail = word.split_off(w);
                out.push(word.into_iter().collect());
                word = tail;
            }
            line.extend(word);
        }
        out.push(line);
    }
    out
}

/// Garde le début et la fin d'un chemin trop long.
pub fn shorten(s: &str, w: usize) -> String {
    let c: Vec<char> = s.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
    if c.len() <= w || w < 8 {
        return c.into_iter().take(w).collect();
    }
    let head = (w - 3) / 3;
    c[..head].iter().chain(&['.', '.', '.']).chain(&c[c.len() - (w - 3 - head)..]).collect()
}

/// Groupes de la clé de récupération BitLocker : 48 chiffres, 8 groupes de 6,
/// chacun multiple de 11 et inférieur à 720896. Renvoie le premier groupe faux.
pub fn check_recovery_key(digits: &str) -> Result<String, String> {
    if digits.len() != 48 {
        return Err(format!("Il faut 48 chiffres, il y en a {}.", digits.len()));
    }
    let groups: Vec<&str> = (0..8).map(|i| &digits[i * 6..i * 6 + 6]).collect();
    match groups.iter().position(|g| g.parse::<u32>().map_or(true, |n| n % 11 != 0 || n >= 720_896)) {
        Some(i) => Err(format!("Le groupe {} ({}) contient une erreur de frappe.", i + 1, groups[i])),
        None => Ok(groups.join("-")),
    }
}

pub const RESET: &str = "\x1b[0;97m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[0;37m";
pub const RED: &str = "\x1b[1;31m";
pub const GREEN: &str = "\x1b[1;32m";
pub const YELLOW: &str = "\x1b[1;33m";
pub const BLUE: &str = "\x1b[1;36m";
const SELECTED: &str = "\x1b[1;37;44m";

pub struct Term {
    raw: Option<libc::termios>,
}

impl Term {
    pub fn open() -> Self {
        // SAFETY: structures initialisées par tcgetattr avant usage ; stdin est ouvert.
        let raw = unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            (libc::tcgetattr(0, &mut t) == 0).then(|| {
                let old = t;
                libc::cfmakeraw(&mut t);
                t.c_oflag |= libc::OPOST | libc::ONLCR;
                // Lecture sans attente : l'appelant décide du délai.
                t.c_cc[libc::VMIN] = 0;
                t.c_cc[libc::VTIME] = 0;
                libc::tcsetattr(0, libc::TCSANOW, &t);
                old
            })
        };
        print!("\x1b[?25l");
        Self { raw }
    }

    pub fn size(&self) -> (usize, usize) {
        // SAFETY: ioctl remplit la structure fournie.
        let (w, h) = unsafe {
            let mut s: libc::winsize = std::mem::zeroed();
            if libc::ioctl(1, libc::TIOCGWINSZ, &mut s) == 0 { (s.ws_col as usize, s.ws_row as usize) } else { (0, 0) }
        };
        (if w < 40 { 80 } else { w.min(200) }, if h < 15 { 25 } else { h })
    }

    pub fn keys(&self) -> Vec<Key> {
        let mut b = [0u8; 256];
        let n = std::io::stdin().lock().read(&mut b).unwrap_or(0);
        decode(&b[..n])
    }

    /// Attend une touche.
    pub fn key(&self) -> Key {
        loop {
            if let Some(k) = self.keys().first() {
                return *k;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// Affiche un écran entier : titre, corps, aide des touches en bas.
    pub fn draw(&self, title: &str, body: &[String], help: &str) {
        let (w, h) = self.size();
        let mut s = String::from("\x1b[H");
        let line = |s: &mut String, t: &str| {
            s.push_str(t);
            s.push_str(RESET);
            s.push_str("\x1b[K\r\n");
        };
        line(&mut s, &format!("{BLUE}  NGUBA {RESET}{DIM} clé de secours {}", env!("CARGO_PKG_VERSION")));
        line(&mut s, &format!("{DIM}{}", "─".repeat(w - 1)));
        line(&mut s, &format!("  {BOLD}{title}"));
        line(&mut s, "");
        let room = h.saturating_sub(7);
        for i in 0..room {
            line(&mut s, body.get(i).map_or("", String::as_str));
        }
        line(&mut s, &format!("{DIM}{}", "─".repeat(w - 1)));
        s.push_str(&format!("{DIM}  {help}{RESET}\x1b[K\x1b[J"));
        let mut o = std::io::stdout().lock();
        let _ = o.write_all(s.as_bytes());
        let _ = o.flush();
    }

    fn text(&self, t: &str) -> Vec<String> {
        wrap(t, self.size().0 - 5).into_iter().map(|l| format!("  {l}")).collect()
    }

    /// Choix dans une liste. `back` : Échap renvoie `None`.
    pub fn menu(&self, title: &str, text: &str, items: &[(&str, &str)], back: bool) -> Option<usize> {
        let mut sel = 0;
        loop {
            let mut b = self.text(text);
            b.push(String::new());
            for (i, (name, detail)) in items.iter().enumerate() {
                let c = if i == sel { SELECTED } else { "" };
                b.push(format!("   {c} {} {name} ", if i == sel { ">" } else { " " }));
                b.extend(wrap(detail, self.size().0 - 12).into_iter().filter(|l| !l.is_empty()).map(|l| format!("       {DIM}{l}")));
            }
            self.draw(title, &b, if back { "Flèches haut et bas : choisir   Entrée : valider   Échap : retour" } else { "Flèches haut et bas : choisir   Entrée : valider" });
            match self.key() {
                Key::Up => sel = sel.checked_sub(1).unwrap_or(items.len() - 1),
                Key::Down | Key::Tab => sel = (sel + 1) % items.len(),
                Key::Enter => return Some(sel),
                Key::Esc if back => return None,
                _ => {}
            }
        }
    }

    pub fn message(&self, title: &str, text: &str) {
        self.draw(title, &self.text(text), "Entrée : continuer");
        while !matches!(self.key(), Key::Enter | Key::Esc) {}
    }

    pub fn wait(&self, title: &str, text: &str) {
        self.draw(title, &self.text(text), "Patientez...");
    }

    /// Saisie de la clé de récupération BitLocker. `None` : passer ce disque.
    pub fn recovery_key(&self, disk: &str, ids: &[String], error: &str) -> Option<String> {
        let mut d = String::new();
        let mut err = error.to_string();
        loop {
            let mut b = self.text(&format!(
                "{disk} est chiffré par BitLocker. Pour l'analyser, il faut sa clé de récupération : 48 chiffres, en 8 groupes de 6.\n\nVous la trouverez, depuis un téléphone, sur le compte Microsoft du PC : aka.ms/myrecoverykey"
            ));
            for id in ids {
                b.push(format!("  Identifiant de clé : {BOLD}{id}"));
            }
            b.push(String::new());
            let shown: Vec<String> = (0..8).map(|i| (0..6).map(|j| d.chars().nth(i * 6 + j).unwrap_or('_')).collect()).collect();
            b.push(format!("    {BOLD}{}", shown[..4].join(" - ")));
            b.push(format!("    {BOLD}{}", shown[4..].join(" - ")));
            b.push(String::new());
            b.extend(self.text(&err).into_iter().map(|l| format!("{YELLOW}{l}")));
            b.push(String::new());
            b.extend(self.text("La clé sert seulement à lire ce disque maintenant. Elle n'est ni enregistrée ni envoyée.").into_iter().map(|l| format!("{DIM}{l}")));
            self.draw("Disque chiffré", &b, "Chiffres : saisir (sans Maj)   Retour arrière : effacer   Entrée : valider   Échap : passer ce disque");
            match self.key() {
                Key::Char(c) if c.is_ascii_digit() && d.len() < 48 => {
                    d.push(c);
                    err.clear();
                }
                Key::Backspace => {
                    d.pop();
                }
                Key::Enter => match check_recovery_key(&d) {
                    Ok(k) => return Some(k),
                    Err(e) => err = e,
                },
                Key::Esc => return None,
                _ => {}
            }
        }
    }

    /// Liste à cocher. `rows` : (libellé, détail, cochable). Renvoie `true` si validé.
    pub fn checklist(&self, title: &str, text: &str, rows: &[(String, String, bool)], on: &mut [bool]) -> bool {
        let mut sel = 0usize;
        loop {
            let (w, h) = self.size();
            let mut b = self.text(text);
            b.push(String::new());
            let per = (h.saturating_sub(8 + b.len()) / 2).max(1);
            let first = sel / per * per;
            for (i, (name, detail, can)) in rows.iter().enumerate().skip(first).take(per) {
                let c = if i == sel { SELECTED } else { "" };
                let mark = if !can { " - " } else if on[i] { "[x]" } else { "[ ]" };
                b.push(format!("  {c} {mark} {} ", shorten(name, w - 10)));
                b.push(format!("        {DIM}{}", shorten(detail, w - 10)));
            }
            b.push(format!("  {DIM}{} sur {}", sel + 1, rows.len()));
            self.draw(title, &b, "Haut et bas : choisir   Espace : cocher   Entrée : continuer   Échap : ne rien enlever");
            match self.key() {
                Key::Up => sel = sel.saturating_sub(1),
                Key::Down => sel = (sel + 1).min(rows.len() - 1),
                Key::PageUp => sel = sel.saturating_sub(per),
                Key::PageDown => sel = (sel + per).min(rows.len() - 1),
                Key::Space if rows[sel].2 => on[sel] = !on[sel],
                Key::Enter => return true,
                Key::Esc => return false,
                _ => {}
            }
        }
    }
}

impl Drop for Term {
    fn drop(&mut self) {
        if let Some(t) = &self.raw {
            // SAFETY: réglages lus à l'ouverture.
            unsafe { libc::tcsetattr(0, libc::TCSANOW, t) };
        }
        println!("\x1b[0m\x1b[?25h");
    }
}

/// Limite le nombre de rafraîchissements de l'écran.
pub struct Ticker(Instant);

impl Ticker {
    pub fn new() -> Self {
        Self(Instant::now() - Duration::from_secs(1))
    }

    pub fn due(&mut self) -> bool {
        let yes = self.0.elapsed() >= Duration::from_millis(200);
        if yes {
            self.0 = Instant::now();
        }
        yes
    }
}

pub fn duration(secs: u64) -> String {
    match (secs / 3600, secs / 60 % 60, secs % 60) {
        (0, 0, s) => format!("{s} s"),
        (0, m, s) => format!("{m} min {s:02} s"),
        (h, m, _) => format!("{h} h {m:02} min"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        assert_eq!(decode(b"\x1b[A\x1b[B 5\r"), [Key::Up, Key::Down, Key::Space, Key::Char('5'), Key::Enter]);
        assert_eq!(decode(b"\x1b"), [Key::Esc]);
        assert_eq!(decode(b"\x1b[15~x"), [Key::Char('x')], "F5 ignorée");
        assert_eq!(decode(b"\x1b["), []);
    }

    #[test]
    fn recovery_key_typos_are_located() {
        let good = "000011".repeat(8);
        assert_eq!(check_recovery_key(&good).unwrap().len(), 55);
        assert!(check_recovery_key("123").unwrap_err().contains("48"));
        let bad = format!("{}000012{}", "000011".repeat(2), "000011".repeat(5));
        assert!(check_recovery_key(&bad).unwrap_err().contains("groupe 3"));
        assert!(check_recovery_key(&"999999".repeat(8)).is_err());
    }

    #[test]
    fn text_fits_the_screen() {
        assert_eq!(wrap("un deux trois quatre", 10), ["un deux", "trois", "quatre"]);
        assert!(wrap(&"x".repeat(35), 10).iter().all(|l| l.len() <= 10));
        assert_eq!(wrap("a\n\nb", 20), ["a", "", "b"]);
        assert_eq!(shorten("C:\\Users\\eric\\AppData\\Local\\x.exe", 20).chars().count(), 20);
        assert_eq!(shorten("a\x1b[31m", 20), "a?[31m", "un nom de fichier ne pilote pas l'écran");
    }
}
