// SPDX-License-Identifier: AGPL-3.0-or-later
//! The tokens this gate has seen issued, and the address leases they carry.
//!
//! A token is kept as its SHA-256 only. Leases live in memory: after a restart the next
//! request with a token renews them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::file::Saver;
use crate::net::home;

/// `last_used` is written at most this often: every write is an fsync.
const USED_EVERY: i64 = 3600;
/// A known token is confirmed with Jellyfin this often, so one ended there ends here.
const RECHECK_EVERY: i64 = 600;
/// Per person; past it the longest unused goes. A device id is the client's own text, so one
/// person could otherwise grow the file without end.
const MAX_PER_USER: usize = 100;

pub fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// An address stays somebody's for this long after their last request.
const FAMILIAR: i64 = 7 * 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Token {
    pub user: String,
    pub user_id: String,
    pub client: String,
    pub device: String,
    pub device_id: String,
    pub created: i64,
    pub last_used: i64,
    #[serde(skip)]
    checked: i64,
}

impl Token {
    pub fn new(user: &str, user_id: &str, d: &crate::creds::Device, now: i64) -> Self {
        Token {
            user: user.into(),
            user_id: user_id.into(),
            client: d.client.clone(),
            device: d.device.clone(),
            device_id: d.id.clone(),
            created: now,
            last_used: now,
            checked: now,
        }
    }
}

/// How long an address may fetch media without a token.
#[derive(Debug, Clone, Copy)]
pub struct LeaseRules {
    /// Ends after this long without any request.
    pub idle: i64,
    /// A request with a token is needed at least this often.
    pub max: i64,
}

#[derive(Default)]
struct Lease {
    /// Last request of any kind that counted.
    seen: i64,
    /// Token hash → when it last came from this address.
    tokens: HashMap<String, i64>,
}

#[derive(Default)]
struct Inner {
    tokens: HashMap<String, Token>,
    leases: HashMap<IpAddr, Lease>,
    /// Home → who used a token there and when, the last one last: outlives the lease, opens nothing.
    homes: HashMap<IpAddr, Vec<(String, i64)>>,
}

/// Why somebody who was refused is probably no stranger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Whose {
    /// This user's device.
    Device(String),
    /// At an address where this user was signed in lately.
    Home(String),
}

pub struct State {
    rules: LeaseRules,
    inner: Arc<Mutex<Inner>>,
    /// Never saved under the lock: every request waits for that.
    saver: Saver,
}

/// What `State::touch` found.
#[derive(Debug, PartialEq, Eq)]
pub enum Known {
    No,
    Yes { recheck: bool },
}

impl State {
    pub fn open(file: PathBuf, rules: LeaseRules) -> Result<Self> {
        let tokens = crate::file::load(&file)?.unwrap_or_default();
        let inner = Arc::new(Mutex::new(Inner {
            tokens,
            leases: HashMap::new(),
            homes: HashMap::new(),
        }));
        let from = inner.clone();
        Ok(State {
            rules,
            inner,
            saver: Saver::new(file, move || {
                let i = from.lock().unwrap_or_else(|e| e.into_inner());
                i.tokens.clone()
            }),
        })
    }

    /// Has this person signed in on this device before?
    pub fn has_device(&self, user_id: &str, device_id: &str) -> bool {
        let i = self.lock();
        i.tokens
            .values()
            .any(|t| t.user_id == user_id && !device_id.is_empty() && t.device_id == device_id)
    }

    /// At shutdown: what changed last still reaches the disk.
    pub fn finish(&self) {
        self.saver.finish();
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic while holding it cannot leave the maps half-changed.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remember a token. One per person and device: Jellyfin ends the older one itself. With at most `max`
    /// devices for this person: the longest unused go.
    pub fn add(&self, max: usize, hash: String, t: Token) {
        let mut i = self.lock();
        if !t.device_id.is_empty() {
            i.tokens
                .retain(|_, o| o.device_id != t.device_id || o.user_id != t.user_id);
        }
        let mut held: Vec<_> = i
            .tokens
            .iter()
            .filter(|(_, o)| o.user_id == t.user_id)
            // `checked` is newer, but only in memory.
            .map(|(h, o)| (o.last_used.max(o.checked), h.clone()))
            .collect();
        held.sort_unstable();
        for (_, old) in held.iter().take((held.len() + 1).saturating_sub(max.min(MAX_PER_USER))) {
            i.tokens.remove(old);
        }
        i.tokens.insert(hash, t);
        self.saver.soon();
    }

    pub fn remove(&self, hash: &str) {
        if self.lock().tokens.remove(hash).is_some() {
            self.saver.soon();
        }
    }

    pub fn devices(&self, user_id: &str) -> usize {
        self.lock().tokens.values().filter(|t| t.user_id == user_id).count()
    }

    /// Every device of this Jellyfin user.
    pub fn remove_user(&self, user_id: &str) {
        let mut i = self.lock();
        let before = i.tokens.len();
        i.tokens.retain(|_, t| t.user_id != user_id);
        if i.tokens.len() != before {
            self.saver.soon();
        }
    }

    pub fn knows(&self, hash: &str) -> bool {
        self.lock().tokens.contains_key(hash)
    }

    /// A request with this token from `ip`: renews its lease.
    pub fn touch(&self, hash: &str, ip: IpAddr, now: i64) -> Known {
        let mut i = self.lock();
        let Some(t) = i.tokens.get_mut(hash) else {
            return Known::No;
        };
        let recheck = now - t.checked >= RECHECK_EVERY;
        if recheck {
            t.checked = now;
        }
        let user = t.user.clone();
        if now - t.last_used >= USED_EVERY {
            t.last_used = now;
            self.saver.soon();
        }
        if i.homes.len() > 1000 {
            i.homes.retain(|_, all| all.iter().any(|(_, at)| now - *at < FAMILIAR));
        }
        let here = i.homes.entry(home(ip)).or_default();
        here.retain(|(u, at)| *u != user && now - *at < FAMILIAR);
        here.push((user, now));
        let max = self.rules.max;
        if i.leases.len() > 1000 {
            i.leases.retain(|_, l| now - l.seen < max);
        }
        let l = i.leases.entry(home(ip)).or_default();
        l.seen = now;
        l.tokens.insert(hash.to_string(), now);
        Known::Yes { recheck }
    }

    /// Who a refused device or address probably is. A device names itself: good for a message, never to let it in.
    pub fn whose(&self, device_id: &str, ip: IpAddr, now: i64) -> Option<Whose> {
        let i = self.lock();
        let device = i
            .tokens
            .values()
            .find(|t| !device_id.is_empty() && t.device_id == device_id);
        device.map(|t| Whose::Device(t.user.clone())).or_else(|| {
            let (user, at) = i.homes.get(&home(ip))?.last()?;
            (now - at < FAMILIAR).then(|| Whose::Home(user.clone()))
        })
    }

    /// Did this Jellyfin user sign in on this device or from this address before? What a client says of its device is
    /// no proof: this only decides which count its wrong passwords go to.
    pub fn known(&self, user: &str, device_id: &str, ip: IpAddr, now: i64) -> Option<String> {
        let i = self.lock();
        let same = |u: &str| u.to_lowercase() == user.to_lowercase();
        let device = |t: &Token| !device_id.is_empty() && t.device_id == device_id && same(&t.user);
        if i.tokens.values().any(device) {
            return Some(format!("device {device_id}"));
        }
        let here = i.homes.get(&home(ip))?;
        let lately = here.iter().any(|(u, at)| same(u) && now - at < FAMILIAR);
        lately.then(|| format!("home {}", home(ip)))
    }

    /// May `ip` fetch media without a token? Watching renews the idle time, not the maximum.
    pub fn leased(&self, ip: IpAddr, now: i64) -> bool {
        let rules = self.rules;
        let Inner { tokens, leases, .. } = &mut *self.lock();
        let Some(l) = leases.get_mut(&home(ip)) else {
            return false;
        };
        l.tokens.retain(|h, at| now - *at < rules.max && tokens.contains_key(h));
        let ok = !l.tokens.is_empty() && now - l.seen < rules.idle;
        if ok {
            l.seen = now;
        } else {
            leases.remove(&home(ip));
        }
        ok
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::creds::Device;

    pub fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("jf-{}", hex::encode(crate::random_bytes::<8>())));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const H: i64 = 3600;
    const RULES: LeaseRules = LeaseRules {
        idle: 2 * H,
        max: 24 * H,
    };

    fn token(dev: &str) -> Token {
        Token::new(
            "ana",
            "u1",
            &Device {
                id: dev.into(),
                ..Device::default()
            },
            0,
        )
    }

    #[test]
    fn lease_follows_the_token() {
        let s = State::open(tmp().join("s.json"), RULES).unwrap();
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        assert_eq!(s.touch("h", a, 0), Known::No);
        assert!(!s.leased(a, 0));
        s.add(MAX_PER_USER, "h".into(), token("d"));
        assert!(matches!(s.touch("h", a, 0), Known::Yes { recheck: false }));
        assert!(s.leased(a, 2 * H - 1));
        assert!(!s.leased(b, 1));
        // Watching keeps it, up to the maximum since the last token.
        for h in 2..24 {
            assert!(s.leased(a, h * H), "hour {h}");
        }
        assert!(!s.leased(a, 24 * H));
        // Idle ends it.
        s.touch("h", a, 30 * H);
        assert!(!s.leased(a, 32 * H));
        // Removing the token ends it at once.
        s.touch("h", a, 40 * H);
        s.remove("h");
        assert!(!s.leased(a, 40 * H));
    }

    #[test]
    fn ipv6_leases_the_home_not_the_address() {
        let s = State::open(tmp().join("s.json"), RULES).unwrap();
        s.add(MAX_PER_USER, "h".into(), token("d"));
        s.touch("h", "2001:db8:1:2::5".parse().unwrap(), 0);
        assert!(s.leased("2001:db8:1:2:ffff::9".parse().unwrap(), 1));
        assert!(!s.leased("2001:db8:1:3::5".parse().unwrap(), 1));
    }

    #[test]
    fn one_token_per_person_and_device_and_it_survives_a_restart() {
        let f = tmp().join("s.json");
        let s = State::open(f.clone(), RULES).unwrap();
        s.add(MAX_PER_USER, "a".into(), token("tv"));
        s.add(MAX_PER_USER, "b".into(), token("phone"));
        s.add(MAX_PER_USER, "c".into(), token("tv"));
        s.finish();
        let s = State::open(f, RULES).unwrap();
        assert_eq!((s.knows("a"), s.knows("b"), s.knows("c")), (false, true, true));
        assert!(matches!(
            s.touch("b", "192.0.2.1".parse().unwrap(), 1),
            Known::Yes { .. }
        ));
    }
}
