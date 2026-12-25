// SPDX-License-Identifier: AGPL-3.0-or-later
//! A limit on tries per key (an address) within a time.
//!
//! A try counts before it is made and is given back when it was right: tries sent all at
//! once would otherwise each see a count of zero.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;

use crate::net;

pub struct Brake<K> {
    max: u32,
    window: i64,
    tries: Mutex<HashMap<K, (u32, i64)>>,
}

impl<K: Eq + Hash> Brake<K> {
    pub fn new(max: u32, window: i64) -> Self {
        Brake {
            max,
            window,
            tries: Mutex::default(),
        }
    }

    /// Count a try; `false` = too many already, do not make it.
    pub fn take(&self, key: K, now: i64) -> bool {
        let Ok(mut m) = self.tries.lock() else {
            return false;
        };
        m.retain(|_, (_, since)| now - *since < self.window);
        let n = &mut m.entry(key).or_insert((0, now)).0;
        let free = *n < self.max;
        *n += u32::from(free);
        free
    }

    /// The try was not a wrong guess.
    pub fn give_back(&self, key: &K) {
        if let Ok(mut m) = self.tries.lock()
            && let Some((n, _)) = m.get_mut(key)
        {
            *n = n.saturating_sub(1);
        }
    }
}

const WINDOW: i64 = 15 * 60;

/// Wrong passwords: per home, per a provider's block and per account, as porter counts them. Whoever signed in to the
/// account from this device or address before has a count of their own: strangers can use up the one they share, and
/// must not lock anybody out with it.
pub struct Guesses {
    home: Brake<IpAddr>,
    block: Brake<IpAddr>,
    account: Brake<String>,
}

/// A place somebody signed in to an account from before (`State::known`).
pub type Before = String;

#[derive(Debug, PartialEq, Eq)]
pub enum Full {
    Place,
    Account,
}

impl Default for Guesses {
    fn default() -> Self {
        Guesses {
            home: Brake::new(20, WINDOW),
            block: Brake::new(100, WINDOW),
            account: Brake::new(30, WINDOW),
        }
    }
}

impl Guesses {
    /// First, before anything typed is looked at. `name`: as typed, whether or not there is one: a limit that only
    /// real names have would tell which are real.
    pub fn place(&self, ip: IpAddr, name: &str, before: Option<&Before>, now: i64) -> Result<(), Full> {
        if before.is_some() {
            return self.count(name, before, now);
        }
        if !self.home.take(net::home(ip), now) {
            return Err(Full::Place);
        }
        if !self.block.take(net::block(ip), now) {
            self.home.give_back(&net::home(ip));
            return Err(Full::Place);
        }
        Ok(())
    }

    /// After `place`, before a password is tried.
    pub fn account(&self, name: &str, before: Option<&Before>, now: i64) -> Result<(), Full> {
        if before.is_some() {
            return Ok(());
        }
        self.count(name, before, now)
    }

    fn count(&self, name: &str, before: Option<&Before>, now: i64) -> Result<(), Full> {
        let free = self.account.take(key(name, before), now);
        if free { Ok(()) } else { Err(Full::Account) }
    }

    /// Only `place` was asked.
    pub fn place_back(&self, ip: IpAddr, name: &str, before: Option<&Before>) {
        if before.is_some() {
            return self.account.give_back(&key(name, before));
        }
        self.home.give_back(&net::home(ip));
        self.block.give_back(&net::block(ip));
    }

    /// It was right, or could not be tried.
    pub fn give_back(&self, ip: IpAddr, name: &str, before: Option<&Before>) {
        self.place_back(ip, name, before);
        self.account_back(name, before);
    }

    /// The password could not be tried, but a one-time code was guessed at: that stays counted for the address, or
    /// codes could be tried without end.
    pub fn account_back(&self, name: &str, before: Option<&Before>) {
        if before.is_none() {
            self.account.give_back(&key(name, before));
        }
    }
}

fn key(name: &str, before: Option<&Before>) -> String {
    // Hashed: people type their password in the name field.
    let name = crate::state::hash(name);
    before.map_or_else(|| name.clone(), |b| format!("{name} {b}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strangers_use_up_their_own_count() {
        let g = Guesses::default();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let known = Some("device d1".to_string());
        // One provider's block, a home after the other.
        let tried = (0..200).filter(|n| {
            let at = ip(&format!("2001:db8:1:{n:x}::1"));
            g.place(at, "ana", None, 0).is_ok()
        });
        assert_eq!(tried.count(), 100);
        assert!(g.place(ip("2001:db8:2::1"), "ana", None, 0).is_ok(), "the next one");
        assert!(g.place(ip("2001:db8:1::1"), "ana", known.as_ref(), 0).is_ok());
        // One account, from everywhere.
        let tried = (0..200).filter(|_| g.account("ana", None, 0).is_ok());
        assert_eq!(tried.count(), 30);
        assert_eq!(g.account("ana", None, 1), Err(Full::Account));
        assert!(g.account("bob", None, 1).is_ok());
        let at = ip("2001:db8:1::1");
        let tried = (0..200).filter(|_| g.place(at, "ana", known.as_ref(), 0).is_ok());
        assert_eq!(tried.count(), 29, "but not for ever");
        g.give_back(at, "ana", known.as_ref());
        assert!(g.place(at, "ana", known.as_ref(), 0).is_ok());
        assert!(g.place(at, "ana", known.as_ref(), 0).is_err());
        assert!(g.account("ana", None, WINDOW).is_ok());
    }

    #[test]
    fn holds_and_lets_go() {
        let b = Brake::new(3, 900);
        for _ in 0..3 {
            assert!(b.take("a", 0));
        }
        assert!(!b.take("a", 899));
        assert!(b.take("b", 1));
        b.give_back(&"a");
        assert!(b.take("a", 1));
        assert!(!b.take("a", 1));
        assert!(b.take("a", 900));
    }
}
