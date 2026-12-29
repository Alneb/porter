// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a YubiKey types when touched (Yubico OTP): its public id, then one AES-128 block, in letters that are the same
//! on most keyboards. Checked here with the key's secrets, so nobody else is asked. Each works once (8).

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, KeyInit};
use anyhow::Result;
use store::{Seal, Transaction, params};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const LETTERS: &[u8; 16] = b"cbdefghijklnrtuv";
const PRIVATE: usize = 6;
/// The private id, then the AES key.
const SECRET: usize = PRIVATE + 16;

/// What was typed, taken apart.
pub struct Typed {
    public: String,
    block: [u8; 16],
}

/// None: not what a key types. Its letters never look like the six digits of an app.
pub fn typed(text: &str) -> Option<Typed> {
    // Caps lock may be on.
    let text = text.trim().to_ascii_lowercase();
    let at = text
        .len()
        .checked_sub(32)
        .filter(|n| (2..=32).contains(n) && n % 2 == 0)?;
    let nibble = |b: u8| LETTERS.iter().position(|l| *l == b).and_then(|n| u8::try_from(n).ok());
    let all = text.bytes().map(nibble).collect::<Option<Vec<u8>>>()?;
    let bytes: Vec<u8> = all.as_chunks::<2>().0.iter().map(|[a, b]| a << 4 | b).collect();
    Some(Typed {
        public: text[..at].to_string(),
        block: bytes[at / 2..].try_into().ok()?,
    })
}

/// As Yubico's programs show them: 12 and 32 hex digits.
pub fn secret(private: &str, key: &str) -> Option<Zeroizing<Vec<u8>>> {
    let plain = |s: &str| Zeroizing::new(s.chars().filter(|c| !c.is_whitespace()).collect::<String>());
    let mut both = Zeroizing::new(vec![0u8; SECRET]);
    let (p, k) = both.split_at_mut(PRIVATE);
    hex::decode_to_slice(&*plain(private), p).ok()?;
    hex::decode_to_slice(&*plain(key), k).ok()?;
    Some(both)
}

/// The key's count of its codes, if this one was made with the secret. It only ever grows.
fn count(secret: &[u8], block: &[u8; 16]) -> Option<i64> {
    let (private, key) = secret.split_at_checked(PRIVATE)?;
    let mut b = (*block).into();
    Aes128::new_from_slice(key).ok()?.decrypt_block(&mut b);
    let b: [u8; 16] = b.into();
    let same = bool::from(b[..PRIVATE].ct_eq(private));
    // The highest bit of the first count is caps lock.
    let plugged = i64::from(u16::from_le_bytes([b[6], b[7]]) & 0x7fff);
    (same && sum(&b) == 0xf0b8).then_some(plugged << 8 | i64::from(b[11]))
}

/// CRC-16 as in ISO 13239: over a whole block with its own sum in it, always the same.
fn sum(b: &[u8]) -> u16 {
    b.iter().fold(0xffff, |all, b| {
        (0..8).fold(
            all ^ u16::from(*b),
            |c, _| if c & 1 == 1 { c >> 1 ^ 0x8408 } else { c >> 1 },
        )
    })
}

/// What a sealed secret is bound to.
fn place(person: &str, public: &str) -> String {
    format!("touches:secret:{person}:{public}")
}

/// Uses the code up in every account that has this key: seen in one, it is good for none. Whose it was new for, and
/// whether any had it already.
fn spend(t: &Transaction, seal: &Seal, c: &Typed, now: i64) -> Result<(Vec<String>, bool)> {
    let mut q = t.prepare("SELECT person, secret FROM touches WHERE public = ?1")?;
    let all = q.query_map([&c.public], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let all = all.collect::<Result<Vec<(String, Vec<u8>)>, _>>()?;
    let (mut new, mut old) = (Vec::new(), false);
    for (person, sealed) in all {
        let secret = seal.open(&sealed, &place(&person, &c.public))?;
        let Some(count) = count(&secret, &c.block) else {
            continue;
        };
        let n = t.execute(
            "UPDATE touches SET counter = ?3, used = ?4 WHERE person = ?1 AND public = ?2 AND counter < ?3",
            params![person, c.public, count, now],
        )?;
        if n == 1 {
            new.push(person);
        } else {
            old = true;
        }
    }
    Ok((new, old))
}

/// Is it from a key of theirs, and not used before? Uses it up.
pub fn take(t: &Transaction, seal: &Seal, person: &str, c: &Typed, now: i64) -> Result<bool> {
    let (new, _) = spend(t, seal, c, now)?;
    Ok(new.iter().any(|p| p == person))
}

/// Saves a key once a code from it was right.
pub fn add(t: &Transaction, seal: &Seal, person: &str, secret: &[u8], c: &Typed, now: i64) -> Result<bool> {
    let Some(count) = count(secret, &c.block) else {
        return Ok(false);
    };
    if spend(t, seal, c, now)?.1 {
        return Ok(false);
    }
    let sealed = seal.close(secret, &place(person, &c.public))?;
    t.execute(
        "INSERT INTO touches (person, public, secret, counter, created) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (person, public) DO UPDATE SET secret = ?3, counter = ?4, created = ?5",
        params![person, c.public, sealed, count, now],
    )?;
    Ok(true)
}

pub fn remove(t: &Transaction, person: &str, public: &str) -> Result<bool> {
    let q = "DELETE FROM touches WHERE person = ?1 AND public = ?2";
    Ok(t.execute(q, [person, public])? == 1)
}

/// What each begins with, and when it was last used.
pub fn of(t: &Transaction, person: &str) -> Result<Vec<(String, Option<i64>)>> {
    let mut q = t.prepare("SELECT public, used FROM touches WHERE person = ?1 ORDER BY created, public")?;
    let all = q.query_map([person], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(all.collect::<Result<_, _>>()?)
}

/// What a key would type. Only tests ask.
#[doc(hidden)]
pub fn for_tests(public: &str, secret: &[u8], plugged: u16, touched: u8) -> String {
    use aes::cipher::BlockCipherEncrypt;
    let mut b = [0u8; 16];
    b[..PRIVATE].copy_from_slice(&secret[..PRIVATE]);
    b[6..8].copy_from_slice(&plugged.to_le_bytes());
    b[11] = touched;
    let end = !sum(&b[..14]);
    b[14..].copy_from_slice(&end.to_le_bytes());
    let mut b = b.into();
    if let Ok(k) = Aes128::new_from_slice(&secret[PRIVATE..]) {
        k.encrypt_block(&mut b);
    }
    let b: [u8; 16] = b.into();
    let letter = |n: u8| char::from(LETTERS[usize::from(n)]);
    let block: String = b.iter().flat_map(|b| [letter(b >> 4), letter(b & 15)]).collect();
    format!("{public}{block}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::tests::with_ana;

    const KEY: &str = "ecde18dbe76fbd0c33330f1c354871db";
    const ID: &str = "8792ebfe26cc";
    /// From Yubico's own documentation of the format.
    const CODE: &str = "dteffujehknhfjbrjnlnldnhcujvddbikngjrtgh";

    #[test]
    fn as_yubico_writes_it() {
        let s = secret(ID, KEY).unwrap();
        let c = typed(CODE).unwrap();
        assert_eq!(c.public, "dteffuje");
        assert_eq!(count(&s, &c.block), Some(0x13 << 8 | 0x11));
        assert!(typed(&format!(" {} ", CODE.to_uppercase())).is_some(), "caps lock");
        assert_eq!(count(&secret("8792ebfe26cd", KEY).unwrap(), &c.block), None);
        assert_eq!(count(&secret(ID, &KEY.replace('e', "f")).unwrap(), &c.block), None);
        let made = typed(&for_tests("cccc", &s, 0x8002, 3)).unwrap();
        assert_eq!(
            count(&s, &made.block),
            Some(2 << 8 | 3),
            "without the bit for caps lock"
        );
    }

    #[test]
    fn nothing_else_is_one() {
        for bad in [
            "",
            "123456",
            "hknhfjbrjnlnldnhcujvddbikngjrtgh",
            &CODE[1..],
            &CODE.replace('d', "a"),
            "ñ",
        ] {
            assert!(typed(bad).is_none(), "{bad}");
        }
        assert!(typed(&"c".repeat(66)).is_none());
        for (p, k) in [("", KEY), (ID, ""), (KEY, ID), (&ID[1..], KEY), ("zz92ebfe26cc", KEY)] {
            assert!(secret(p, k).is_none(), "{p} {k}");
        }
        assert!(secret("87 92 eb fe 26 cc", KEY).is_some());
    }

    #[tokio::test]
    async fn each_works_once_whatever_the_account() {
        let (s, ana) = with_ana().await;
        s.change(move |t| {
            t.execute(
                "INSERT INTO people (id, name, state, created) VALUES ('b', 'bob', 'active', 0)",
                [],
            )?;
            let seal = Seal::new(&[7; 32])?;
            let key = secret(ID, KEY).unwrap();
            let c = |plugged, touched| typed(&for_tests("cccc", &key, plugged, touched)).unwrap();
            assert!(!take(t, &seal, &ana, &c(1, 1), 1)?, "not theirs yet");
            assert!(add(t, &seal, &ana, &key, &c(1, 1), 1)?);
            assert!(!take(t, &seal, &ana, &c(1, 1), 2)?, "the one it was added with");
            assert!(!add(t, &seal, "b", &key, &c(1, 1), 2)?, "nor in another account");
            assert!(add(t, &seal, "b", &key, &c(1, 2), 2)?);
            assert!(!take(t, &seal, &ana, &c(1, 2), 2)?, "bob's has used it up for ana");
            assert!(take(t, &seal, &ana, &c(2, 0), 3)?);
            assert!(!take(t, &seal, "b", &c(2, 0), 3)?);
            assert!(!take(t, &seal, &ana, &c(1, 9), 4)?, "older");
            // Somebody else's secret under the same public id changes nothing for them.
            let other = secret("000000000000", KEY).unwrap();
            assert!(add(
                t,
                &seal,
                "b",
                &other,
                &typed(&for_tests("cccc", &other, 99, 0)).unwrap(),
                5
            )?);
            assert!(take(t, &seal, &ana, &c(3, 0), 6)?);
            assert_eq!(of(t, &ana)?, [("cccc".to_string(), Some(6))]);
            assert!(remove(t, &ana, "cccc")? && !remove(t, &ana, "cccc")?);
            assert!(!take(t, &seal, &ana, &c(4, 0), 7)?);
            Ok(())
        })
        .await
        .unwrap();
    }
}
