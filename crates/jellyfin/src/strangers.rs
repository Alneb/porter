// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tokens the gate does not know: how often, and how many at once, Jellyfin is asked about them.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

/// Questions to Jellyfin about unknown tokens, at once and for how long: strangers cause them.
const LOOKUPS: usize = 4;
const WAITING: usize = 64;
/// Times in a row Jellyfin did not answer before it counts as away: one stall must not make
/// everybody wait, or strangers could try to cause it.
const MISSES: u32 = 3;
/// Seconds without questions while it is away.
const AWAY: Duration = Duration::from_secs(2);
pub const LOOKUP_TIME: Duration = Duration::from_secs(3);

/// How long Jellyfin has left questions unanswered.
#[derive(Default)]
struct Silence {
    missed: u32,
    last: Option<Instant>,
    /// Nobody asks before then.
    until: Option<Instant>,
}

/// Tokens Jellyfin did not recognise either: not asked about again for a minute.
pub struct Strangers {
    seen: Mutex<HashMap<String, i64>>,
    /// Tokens used where API keys work → when Jellyfin may be asked about them again.
    inside: Mutex<HashMap<String, i64>>,
    pub asking: Semaphore,
    pub waiting: Semaphore,
    silence: Mutex<Silence>,
}

/// Inside: not asked twice about one token while waiting for, or just after, an answer…
const ASK_AGAIN: i64 = 60;
/// …and rarely once Jellyfin said it is nobody's: an API key is used all day.
const NOBODYS: i64 = 3600;

impl Default for Strangers {
    fn default() -> Self {
        Strangers {
            seen: Mutex::default(),
            inside: Mutex::default(),
            asking: Semaphore::new(LOOKUPS),
            waiting: Semaphore::new(WAITING),
            silence: Mutex::default(),
        }
    }
}

impl Strangers {
    pub fn recent(&self, hash: &str, now: i64) -> bool {
        self.seen
            .lock()
            .is_ok_and(|m| m.get(hash).is_some_and(|at| now - at < 60))
    }

    pub fn add(&self, hash: String, now: i64) {
        note(&self.seen, hash, now);
    }

    /// May Jellyfin be asked about this token from inside? Only one caller gets a yes.
    pub fn turn_inside(&self, hash: &str, now: i64) -> bool {
        let Ok(mut m) = self.inside.lock() else {
            return false;
        };
        if m.get(hash).is_some_and(|next| now < *next) {
            return false;
        }
        bounded(&mut m).insert(hash.into(), now + ASK_AGAIN);
        true
    }

    fn silence(&self) -> std::sync::MutexGuard<'_, Silence> {
        self.silence.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn away(&self) -> bool {
        self.silence().until.is_some_and(|u| Instant::now() < u)
    }

    /// The last question got no answer.
    pub fn unanswered(&self) -> bool {
        self.silence().missed > 0
    }

    pub fn answered(&self) {
        *self.silence() = Silence::default();
    }

    pub fn no_answer(&self, asked: Instant) {
        let (mut s, now) = (self.silence(), Instant::now());
        // Questions that were under way together meet the same stall: it counts once.
        if s.last.is_some_and(|l| asked < l) {
            return;
        }
        s.missed += 1;
        s.last = Some(now);
        // Stays there until an answer comes: then one miss is enough.
        if s.missed >= MISSES {
            s.until = Some(now + AWAY);
        }
    }

    pub fn soon_again(&self, hash: String, now: i64) {
        note(&self.inside, hash, now + AWAY.as_secs() as i64);
    }

    pub fn nobodys(&self, hash: String, now: i64) {
        note(&self.inside, hash, now + NOBODYS);
    }
}

fn bounded(m: &mut HashMap<String, i64>) -> &mut HashMap<String, i64> {
    if m.len() >= 10_000 {
        m.clear();
    }
    m
}

fn note(m: &Mutex<HashMap<String, i64>>, hash: String, at: i64) {
    if let Ok(mut m) = m.lock() {
        bounded(&mut m).insert(hash, at);
    }
}
