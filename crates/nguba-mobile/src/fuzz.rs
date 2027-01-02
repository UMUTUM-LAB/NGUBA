//! A-28 : fichiers et paquets abîmés au hasard. Rien ne doit arrêter le noyau,
//! qui lit ce que n'importe quelle application ou personne peut envoyer.

use crate::{apk, indicators::Indicators, manifest, network, sites::Sites};
use std::io::Cursor;

/// Tirage simple et toujours identique : un échec se rejoue.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n.max(1) as u64) as usize
    }

    fn damage(&mut self, good: &[u8]) -> Vec<u8> {
        let mut d = good.to_vec();
        for _ in 0..1 + self.below(6) {
            if d.is_empty() {
                break;
            }
            let i = self.below(d.len());
            match self.below(5) {
                0 => d[i] = self.below(256) as u8,
                1 => d.truncate(i),
                2 => d[i..].iter_mut().take(4).for_each(|b| *b = 0xff),
                3 => d[i..].iter_mut().take(4).for_each(|b| *b = 0),
                _ => {
                    let part = d[i..(i + 32).min(d.len())].to_vec();
                    d.splice(i..i, part);
                }
            }
        }
        d
    }
}

fn dns(name: &str) -> Vec<u8> {
    let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend(l.bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    let mut p = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 17, 0, 0, 10, 111, 222, 1, 10, 111, 222, 2, 0x9c, 0x40, 0, 53];
    p.extend(((8 + q.len()) as u16).to_be_bytes());
    p.extend([0, 0]);
    p.extend(q);
    let n = p.len() as u16;
    p[2..4].copy_from_slice(&n.to_be_bytes());
    p
}

#[test]
fn damaged_packets() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let (known, sites, ads) = (Indicators::embedded(), Sites::embedded(), Sites::ads());
    let good = dns("www.exemple.org");
    assert!(network::query(&good, &known, &sites, &ads).is_some());
    for _ in 0..60_000 {
        let p = r.damage(&good);
        if let Some(q) = network::query(&p, &known, &sites, &ads) {
            // La question ne sort jamais du paquet.
            assert!(q.end <= p.len() && q.start <= q.end);
        }
        network::refuse(&p, 3);
        network::reset(&p);
        network::answer(&p, &r.damage(&good[28..]));
    }
}

#[test]
fn damaged_applications() {
    use apk::test_support::{dex, v2_block, zip};
    use manifest::test_support::{axml, Val::S};
    let mut r = Rng(42);
    let m = axml(&[("manifest", vec![(0, S("com.exemple"))]), ("uses-permission", vec![(3, S("android.permission.INTERNET"))])]);
    let d = dex(&["https://exemple.org", "exec"]);
    for method in [0, 8] {
        let good = zip(&[("AndroidManifest.xml", &m), ("classes.dex", &d), ("META-INF/A.RSA", b"0\x82\x01\x00")], method, &v2_block(b"certificat"));
        for _ in 0..8_000 {
            let Ok(mut a) = apk::Apk::open(Cursor::new(r.damage(&good))) else { continue };
            a.certificates();
            for e in a.entries.clone() {
                if let Ok(c) = a.read(&e, 1 << 20) {
                    assert!(c.len() <= 1 << 20);
                    manifest::parse(&c);
                    apk::dex_strings(&c, |_| ());
                }
            }
        }
    }
    for _ in 0..50_000 {
        manifest::parse(&r.damage(&m));
        apk::dex_strings(&r.damage(&d), |_| ());
    }
}
