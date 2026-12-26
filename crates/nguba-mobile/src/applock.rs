//! Verrou de l'application : le code n'est jamais gardé. Une clé tirée au hasard est
//! scellée par lui (Argon2id, comme le coffre) ; seul le bon code la rouvre.

use crate::vault::{bad, random, Key, Lock, LOCK};
use std::io;
use zeroize::Zeroizing;

pub const MIN_CODE: usize = 6;

/// Refuse ce qu'un voleur essaierait en premier.
fn check(code: &str) -> io::Result<()> {
    let c: Vec<u32> = code.chars().map(u32::from).collect();
    if c.len() < MIN_CODE {
        return Err(bad(&format!("Choisissez au moins {MIN_CODE} chiffres ou lettres")));
    }
    let step = |d: i64| c.windows(2).all(|w| i64::from(w[1]) - i64::from(w[0]) == d);
    if step(0) || step(1) || step(-1) {
        return Err(bad("Ce code est trop facile à deviner"));
    }
    Ok(())
}

/// Sceau à garder, en hexadécimal.
pub fn seal(code: &str) -> io::Result<String> {
    check(code)?;
    let master: Key = Zeroizing::new(random());
    Ok(hex::encode(Lock::new(&master, code)?.0))
}

pub fn opens(seal: &str, code: &str) -> io::Result<bool> {
    let b: [u8; LOCK] = hex::decode(seal).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| bad("verrou illisible"))?;
    Ok(Lock(b).open(code).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_right_code_opens() {
        let s = seal("274918").unwrap();
        assert!(opens(&s, "274918").unwrap());
        assert!(!opens(&s, "274919").unwrap() && !opens(&s, "").unwrap());
        assert!(!s.contains("274918") && s != seal("274918").unwrap());
        assert!(opens("abc", "274918").is_err());
    }

    #[test]
    fn easy_codes_are_refused() {
        for c in ["12345", "000000", "123456", "987654", "abcdef", ""] {
            assert!(seal(c).is_err(), "{c}");
        }
        assert!(seal("Mbappé7").is_ok());
    }
}
