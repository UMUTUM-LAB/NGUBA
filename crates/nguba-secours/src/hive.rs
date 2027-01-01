//! Lecture minimale d'une ruche du registre de Windows (fichier `SYSTEM`…).
//!
//! Le fichier vient d'un PC peut-être infecté : chaque décalage est contrôlé,
//! et une ruche abîmée donne « rien trouvé », jamais un arrêt du programme.

const BASE: usize = 0x1000;
/// Au-delà, la liste est considérée comme abîmée.
const MAX_ITEMS: usize = 100_000;
/// Plus grande valeur lue : des milliers de valeurs pointant toutes vers la même
/// énorme donnée rempliraient la mémoire.
const MAX_DATA: u32 = 1 << 20;

pub struct Hive {
    d: Vec<u8>,
}

#[derive(Clone, Copy)]
pub struct Key(usize);

pub struct Value {
    pub name: String,
    pub data: Vec<u8>,
}

impl Value {
    pub fn text(&self) -> String {
        utf16(&self.data).trim_end_matches('\0').to_string()
    }

    pub fn u32(&self) -> Option<u32> {
        Some(u32::from_le_bytes(self.data.get(..4)?.try_into().ok()?))
    }
}

fn utf16(b: &[u8]) -> String {
    String::from_utf16_lossy(&b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>())
}

impl Hive {
    pub fn parse(d: Vec<u8>) -> Option<Self> {
        (d.len() > BASE && d.starts_with(b"regf")).then_some(Self { d })
    }

    fn get(&self, at: usize, n: usize) -> Option<&[u8]> {
        self.d.get(at..at.checked_add(n)?)
    }

    fn u16(&self, at: usize) -> Option<usize> {
        Some(u16::from_le_bytes(self.get(at, 2)?.try_into().ok()?) as usize)
    }

    fn u32(&self, at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.get(at, 4)?.try_into().ok()?))
    }

    /// Contenu d'une cellule (après ses 4 octets de taille).
    fn cell(&self, offset: u32) -> Option<usize> {
        (offset != u32::MAX).then(|| BASE + offset as usize + 4)
    }

    fn name(&self, at: usize, len: usize, ascii: bool) -> Option<String> {
        let b = self.get(at, len)?;
        Some(if ascii { b.iter().map(|&c| c as char).collect() } else { utf16(b) })
    }

    fn key_at(&self, offset: u32) -> Option<Key> {
        let c = self.cell(offset)?;
        (self.get(c, 2)? == b"nk").then_some(Key(c))
    }

    pub fn root(&self) -> Option<Key> {
        self.key_at(self.u32(0x24)?)
    }

    pub fn key_name(&self, k: Key) -> Option<String> {
        self.name(k.0 + 0x4C, self.u16(k.0 + 0x48)?, self.u16(k.0 + 2)? & 0x20 != 0)
    }

    pub fn subkeys(&self, k: Key) -> Vec<Key> {
        let mut out = Vec::new();
        if self.u32(k.0 + 0x14).is_some_and(|n| n > 0) {
            if let Some(list) = self.u32(k.0 + 0x1C) {
                self.collect(list, 0, &mut 0, &mut out);
            }
        }
        out
    }

    fn collect(&self, list: u32, depth: u8, seen: &mut usize, out: &mut Vec<Key>) -> Option<()> {
        let c = self.cell(list)?;
        let n = self.u16(c + 2)?;
        let kind = self.get(c, 2)?.to_vec();
        let step = if kind == b"lf" || kind == b"lh" { 8 } else { 4 };
        for i in 0..n {
            // Compte aussi les entrées abîmées, sinon des listes croisées
            // tourneraient des milliards de fois sans rien trouver.
            *seen += 1;
            if *seen > MAX_ITEMS {
                break;
            }
            let off = self.u32(c + 4 + i * step)?;
            match &kind[..] {
                b"lf" | b"lh" | b"li" => out.extend(self.key_at(off)),
                // Liste de listes : un seul niveau existe.
                b"ri" if depth == 0 => {
                    self.collect(off, 1, seen, out);
                }
                _ => return None,
            }
        }
        Some(())
    }

    pub fn values(&self, k: Key) -> Vec<Value> {
        let n = self.u32(k.0 + 0x24).unwrap_or(0) as usize;
        let Some(list) = self.u32(k.0 + 0x28).and_then(|o| self.cell(o)) else { return vec![] };
        (0..n.min(MAX_ITEMS)).map_while(|i| self.u32(list + i * 4)).filter_map(|o| self.value_at(o)).collect()
    }

    fn value_at(&self, offset: u32) -> Option<Value> {
        let c = self.cell(offset)?;
        if self.get(c, 2)? != b"vk" {
            return None;
        }
        let name = self.name(c + 0x14, self.u16(c + 2)?, self.u16(c + 0x10)? & 1 != 0)?;
        let len = self.u32(c + 4)?;
        // Bit de poids fort : la donnée (4 octets au plus) est à la place du décalage.
        if len & 0x8000_0000 == 0 && len > MAX_DATA {
            return None;
        }
        let data = if len & 0x8000_0000 != 0 {
            self.get(c + 8, (len & 0x7FFF_FFFF).min(4) as usize)?
        } else {
            self.get(self.cell(self.u32(c + 8)?)?, len as usize)?
        };
        Some(Value { name, data: data.to_vec() })
    }

    /// Clé désignée par un chemin (`Select`, `ControlSet001\Control`…), sans tenir compte de la casse.
    pub fn open(&self, path: &str) -> Option<Key> {
        path.split('\\').filter(|p| !p.is_empty()).try_fold(self.root()?, |k, part| {
            self.subkeys(k).into_iter().find(|&s| self.key_name(s).is_some_and(|n| n.eq_ignore_ascii_case(part)))
        })
    }

    pub fn value(&self, path: &str, name: &str) -> Option<Value> {
        self.values(self.open(path)?).into_iter().find(|v| v.name.eq_ignore_ascii_case(name))
    }

    /// `ControlSet00N` utilisé par Windows.
    pub fn control_set(&self) -> String {
        format!("ControlSet{:03}", self.value("Select", "Current").and_then(|v| v.u32()).unwrap_or(1))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Ruche fabriquée avec hivex (`tools/secours/ruche-essai.sh`).
    pub fn sample() -> Vec<u8> {
        include_bytes!("../tests/SYSTEM.hive").to_vec()
    }

    #[test]
    fn reads_keys_and_values() {
        let h = Hive::parse(sample()).unwrap();
        assert_eq!(h.control_set(), "ControlSet001");
        let k = h.open("mounteddevices").unwrap();
        assert!(h.values(k).iter().any(|v| v.name == r"\DosDevices\C:"));
        let img = h.value(r"ControlSet001\Services\qNxeSN", "ImagePath").unwrap();
        assert!(img.text().starts_with("rundll32.exe"), "{}", img.text());
        assert!(h.open(r"ControlSet001\Absente").is_none());
    }

    #[test]
    fn damaged_hives_never_panic() {
        assert!(Hive::parse(b"regf".to_vec()).is_none());
        let good = sample();
        let walk = |d: Vec<u8>| {
            if let Some(h) = Hive::parse(d) {
                let mut todo: Vec<Key> = h.root().into_iter().collect();
                for _ in 0..500 {
                    let Some(k) = todo.pop() else { break };
                    h.key_name(k);
                    h.values(k);
                    todo.extend(h.subkeys(k));
                }
            }
        };
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..3000 {
            let mut d = good.clone();
            for _ in 0..6 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = x as usize % d.len();
                d[i] = (x >> 40) as u8;
            }
            walk(d);
        }
        for n in (BASE..good.len()).step_by(97) {
            walk(good[..n].to_vec());
        }
    }
}
