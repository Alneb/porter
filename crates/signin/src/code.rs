// SPDX-License-Identifier: AGPL-3.0-or-later
//! Codes from an app (TOTP: SHA-1, six digits, 30 seconds, as every app has them). Each works once (8).

use anyhow::Result;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use store::{Transaction, params};
use subtle::ConstantTimeEq;

const STEP: i64 = 30;

/// The step a code belongs to: now, or one before or after for a clock that is off.
fn step_of(secret: &[u8], code: &str, now: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut found = None;
    for s in [now / STEP - 1, now / STEP, now / STEP + 1] {
        // All three every time: the answer's time does not tell which it was.
        if bool::from(at(secret, s)?.as_bytes().ct_eq(code.as_bytes())) {
            found = Some(s);
        }
    }
    found
}

fn at(secret: &[u8], step: i64) -> Option<String> {
    let mut m = Hmac::<Sha1>::new_from_slice(secret).ok()?;
    m.update(&step.to_be_bytes());
    let n = digits(&m.finalize().into_bytes().into());
    Some(format!("{n:06}"))
}

/// RFC 4226, 5.3: four bytes from where the last half-byte says, without their first bit.
fn digits(h: &[u8; 20]) -> u32 {
    let o = usize::from(h[19] & 15);
    (u32::from_be_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]) & 0x7fff_ffff) % 1_000_000
}

#[cfg(kani)]
#[kani::proof]
fn digits_never_panics_and_fits_six() {
    assert!(digits(&kani::any()) < 1_000_000);
}

/// Is it right, and not used before? Uses it up. `secret`: already opened from its seal.
pub fn take(t: &Transaction, person: &str, secret: &[u8], code: &str, now: i64) -> Result<bool> {
    let Some(step) = step_of(secret, code, now) else {
        return Ok(false);
    };
    let used = t.execute(
        "UPDATE codes SET last_step = ?2 WHERE person = ?1 AND last_step < ?2",
        params![person, step],
    )?;
    Ok(used == 1)
}

/// What a person's sealed secret is bound to.
pub fn place(person: &str) -> String {
    format!("codes:secret:{person}")
}

/// Saves a new secret once a code from it was right. `sealed`: the same, for keeping.
pub fn set_up(t: &Transaction, person: &str, secret: &[u8], sealed: &[u8], code: &str, now: i64) -> Result<bool> {
    let Some(step) = step_of(secret, code, now) else {
        return Ok(false);
    };
    t.execute(
        "INSERT INTO codes (person, secret, last_step, created) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (person) DO UPDATE SET secret = ?2, last_step = ?3, created = ?4",
        params![person, sealed, step, now],
    )?;
    Ok(true)
}

/// What an authenticator app would show. Only tests of other crates ask.
#[doc(hidden)]
pub fn now_for_tests(secret: &[u8], now: i64) -> String {
    at(secret, now / STEP).unwrap_or_default()
}

/// RFC 4648, without padding: what authenticator apps read.
pub fn base32(bytes: &[u8]) -> String {
    let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    for five in bytes.chunks(5) {
        let mut b = [0u8; 8];
        b[3..3 + five.len()].copy_from_slice(five);
        let all = u64::from_be_bytes(b);
        for i in 0..(five.len() * 8).div_ceil(5) {
            let at = usize::try_from(all >> (35 - 5 * i) & 31).unwrap_or(0);
            out.push(char::from(letters[at]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::tests::with_ana;

    #[test]
    fn as_authenticator_apps_read_it() {
        for (plain, text) in [
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32(plain.as_bytes()), text);
        }
    }

    const KEY: &[u8] = b"12345678901234567890";

    /// RFC 6238, appendix B (its last six digits).
    #[test]
    fn the_standard() {
        for (time, code) in [
            (59, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ] {
            assert_eq!(at(KEY, time / STEP).unwrap(), code);
            assert_eq!(step_of(KEY, code, time), Some(time / STEP));
            assert_eq!(step_of(KEY, code, time + 30), Some(time / STEP));
            assert_eq!(step_of(KEY, code, time + 90), None);
        }
        assert!(step_of(KEY, "287 082", 59).is_some());
        for bad in ["", "28708", "2870820", "28708x", "２87082"] {
            assert_eq!(step_of(KEY, bad, 59), None);
        }
    }

    #[tokio::test]
    async fn each_works_once() {
        let (s, ana) = with_ana().await;
        s.change(move |t| {
            t.execute("INSERT INTO codes VALUES (?1, x'00', 0, 0)", [&ana])?;
            assert!(!take(t, &ana, KEY, "000000", 59)?);
            assert!(take(t, &ana, KEY, "287082", 59)?);
            assert!(!take(t, &ana, KEY, "287082", 59)?, "the same again");
            assert!(!take(t, &ana, KEY, &at(KEY, 0).unwrap(), 59)?, "an older one");
            assert!(take(t, &ana, KEY, &at(KEY, 2).unwrap(), 65)?);
            assert!(!take(t, "nobody", KEY, "287082", 59)?);
            Ok(())
        })
        .await
        .unwrap();
    }
}
