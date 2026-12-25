// SPDX-License-Identifier: AGPL-3.0-or-later
//! One-time sign-in codes, typed in an app's password field.
//! In memory only: a restart costs a new code.
//!
//! 8 of 31 letters are 39.6 bits. A wrong try ends no code: anybody could end the owner's that way. What stops
//! guessing is the gate's limit per address (`brake`), and that a code lasts ten minutes.

use std::collections::HashMap;
use std::sync::Mutex;

const LEN: usize = 8;
/// No 0/O, 1/I/L: they are read off a screen and typed on a TV remote.
const ALPHABET: &[u8; 31] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
pub const VALID_MINUTES: i64 = 10;

pub struct Code {
    hash: String,
    pub made: i64,
    until: i64,
}

/// What a typed password was, as a code.
pub enum Tried {
    Right(Code),
    /// There is one, and this is not it: a guess at it.
    Wrong,
    /// There is none to guess at.
    None,
}

/// One live code per account (lowercase Jellyfin name).
#[derive(Default)]
pub struct Codes(Mutex<HashMap<String, Code>>);

fn normal(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

impl Codes {
    pub fn new_for(&self, user: &str, now: i64) -> String {
        let mut code = String::new();
        while code.len() < LEN {
            // 248 = 8 × 31: the bytes above it would favour the first letters.
            code.extend(
                crate::random_bytes::<16>()
                    .iter()
                    .filter(|b| **b < 248)
                    .take(LEN - code.len())
                    .map(|b| char::from(ALPHABET[usize::from(b % 31)])),
            );
        }
        let entry = Code {
            hash: crate::state::hash(&code),
            made: now,
            until: now + VALID_MINUTES * 60,
        };
        if let Ok(mut m) = self.0.lock() {
            m.retain(|_, c| c.until > now);
            m.insert(user.to_lowercase(), entry);
        }
        code
    }

    /// Is `typed` this account's code? A right one is used up, unless put back.
    pub fn redeem(&self, user: &str, typed: &str, now: i64) -> Tried {
        let Ok(mut m) = self.0.lock() else {
            return Tried::None;
        };
        m.retain(|_, c| c.until > now);
        let key = user.to_lowercase();
        // Comparing digests: the time taken says nothing about the code.
        match m.get(&key).map(|c| c.hash == crate::state::hash(&normal(typed))) {
            Some(true) => m.remove(&key).map_or(Tried::None, Tried::Right),
            Some(false) => Tried::Wrong,
            None => Tried::None,
        }
    }

    /// It was right, but Jellyfin could not let them in. A newer one made meanwhile stays.
    pub fn put_back(&self, user: &str, code: Code) {
        if let Ok(mut m) = self.0.lock() {
            m.entry(user.to_lowercase()).or_insert(code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn right(t: Tried) -> Option<Code> {
        if let Tried::Right(c) = t { Some(c) } else { None }
    }

    #[test]
    fn a_code_works_once_for_its_account() {
        let c = Codes::default();
        let code = c.new_for("Alice", 0);
        assert_eq!(code.len(), LEN);
        assert!(right(c.redeem("bob", &code, 1)).is_none());
        let typed = format!(" {}-{}", code[..4].to_lowercase(), &code[4..]);
        let used = right(c.redeem("alice", &typed, 1)).unwrap();
        assert!(right(c.redeem("alice", &code, 1)).is_none());
        c.put_back("Alice", used);
        assert!(right(c.redeem("alice", &code, 1)).is_some(), "Jellyfin was away");
        let late = c.new_for("alice", 0);
        assert!(right(c.redeem("alice", &late, VALID_MINUTES * 60)).is_none());
        let good = c.new_for("alice", 0);
        for _ in 0..1000 {
            assert!(right(c.redeem("alice", "wrong", 1)).is_none());
        }
        assert!(right(c.redeem("alice", &good, 1)).is_some(), "strangers cannot end it");
    }
}
