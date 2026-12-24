// SPDX-License-Identifier: AGPL-3.0-or-later
//! A limit on tries per key (an address) within a time.
//!
//! A try counts before it is made and is given back when it was right: tries sent all at
//! once would otherwise each see a count of zero.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;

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

#[cfg(test)]
mod tests {
    use super::*;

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
