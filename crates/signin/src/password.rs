// SPDX-License-Identifier: AGPL-3.0-or-later
//! Passwords. An unknown name costs what a known one does (6), and only a few are checked at once,
//! so that many tries do not use up the memory (9).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, anyhow};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

/// As Authelia's, so hashes brought over and new ones cost the same: 64 MiB, 3 passes, 4 lanes.
const COST: (u32, u32, u32) = (64 * 1024, 3, 4);

#[derive(Clone)]
pub struct Passwords {
    argon: Argon2<'static>,
    /// Compared when there is no such person, or no password.
    nobody: Arc<str>,
    at_once: Arc<Semaphore>,
    waiting: Arc<AtomicUsize>,
    queue: usize,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Checked {
    Right,
    Wrong,
    /// Too many at once: ask to try again in a moment. Says nothing about the password.
    Busy,
}

struct Waits(Arc<AtomicUsize>);
impl Drop for Waits {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Passwords {
    /// `at_once` checks run, `queue` more wait.
    pub fn new(at_once: usize, queue: usize) -> Result<Self> {
        Self::with_cost(COST, at_once, queue)
    }

    pub fn with_cost(cost: (u32, u32, u32), at_once: usize, queue: usize) -> Result<Self> {
        let p = Params::new(cost.0, cost.1, cost.2, None).map_err(|e| anyhow!("argon2: {e}"))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
        let nobody = hash(&argon, store::new_id()?.as_bytes())?;
        Ok(Passwords {
            argon,
            nobody: nobody.into(),
            at_once: Arc::new(Semaphore::new(at_once)),
            waiting: Arc::default(),
            queue,
        })
    }

    /// `stored`: `None` when there is no such person or they have no password.
    pub async fn check(&self, stored: Option<String>, given: Zeroizing<String>) -> Result<Checked> {
        let nobody = self.nobody.clone();
        let argon = self.argon.clone();
        let work = move || {
            let known = stored.as_deref();
            let h = PasswordHash::new(known.unwrap_or(&nobody));
            let h = h.map_err(|e| anyhow!("a stored password is malformed: {e}"))?;
            // The cost comes from the stored hash, so one brought over keeps working.
            let same = argon.verify_password(given.as_bytes(), &h).is_ok();
            anyhow::Ok(same && known.is_some())
        };
        Ok(match self.run(work).await? {
            None => Checked::Busy,
            Some(true) => Checked::Right,
            Some(false) => Checked::Wrong,
        })
    }

    /// `None`: too busy.
    pub async fn hash(&self, given: Zeroizing<String>) -> Result<Option<String>> {
        let argon = self.argon.clone();
        self.run(move || hash(&argon, given.as_bytes())).await
    }

    async fn run<T: Send + 'static>(&self, work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<Option<T>> {
        let limit = self.queue + self.at_once.available_permits();
        if self.waiting.fetch_add(1, Ordering::SeqCst) >= limit {
            self.waiting.fetch_sub(1, Ordering::SeqCst);
            return Ok(None);
        }
        let waits = Waits(self.waiting.clone());
        let permit = self.at_once.clone().acquire_owned().await?;
        drop(waits);
        // The permit goes along: who hangs up does not make room for one more.
        let work = move || {
            let _permit = permit;
            work()
        };
        let done = tokio::task::spawn_blocking(work).await;
        done.context("checking a password panicked")?.map(Some)
    }
}

fn hash(argon: &Argon2, password: &[u8]) -> Result<String> {
    let mut salt = [0u8; 16];
    store::random(&mut salt)?;
    let salt = SaltString::encode_b64(&salt).map_err(|e| anyhow!("salt: {e}"))?;
    let h = argon.hash_password(password, &salt);
    Ok(h.map_err(|e| anyhow!("argon2: {e}"))?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.into())
    }

    #[tokio::test]
    async fn right_wrong_and_nobody() {
        let p = Passwords::with_cost((64, 1, 1), 2, 8).unwrap();
        let h = p.hash(pw("correct horse")).await.unwrap().unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=64,t=1,p=1$"));
        let ask = |h: Option<&str>, g| p.check(h.map(String::from), pw(g));
        assert_eq!(ask(Some(&h), "correct horse").await.unwrap(), Checked::Right);
        assert_eq!(ask(Some(&h), "correct horsf").await.unwrap(), Checked::Wrong);
        assert_eq!(ask(None, "correct horse").await.unwrap(), Checked::Wrong);
        assert!(ask(Some("not a hash"), "x").await.is_err());
    }

    /// A hash that was brought over keeps the cost written in it.
    #[tokio::test]
    async fn a_hash_with_its_own_cost() {
        let old = Passwords::with_cost((128, 2, 2), 1, 1).unwrap();
        let h = old.hash(pw("carried over")).await.unwrap();
        let p = Passwords::with_cost((64, 1, 1), 1, 1).unwrap();
        assert_eq!(p.check(h, pw("carried over")).await.unwrap(), Checked::Right);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_crowd_is_turned_away() {
        let p = Passwords::with_cost((8192, 3, 1), 1, 3).unwrap();
        let mut all = tokio::task::JoinSet::new();
        for _ in 0..40 {
            let p = p.clone();
            all.spawn(async move { p.check(None, pw("x")).await.unwrap() });
        }
        let (mut busy, mut wrong) = (0, 0);
        while let Some(r) = all.join_next().await {
            match r.unwrap() {
                Checked::Busy => busy += 1,
                Checked::Wrong => wrong += 1,
                Checked::Right => panic!("nobody's password was right"),
            }
        }
        assert!(busy > 0 && wrong >= 4, "{busy} busy, {wrong} checked");
        assert_eq!(p.check(None, pw("x")).await.unwrap(), Checked::Wrong, "it recovers");
    }
}
