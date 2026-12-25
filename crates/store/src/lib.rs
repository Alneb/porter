// SPDX-License-Identifier: AGPL-3.0-or-later
//! The database: one SQLite file.
//!
//! A change is one function run in one transaction on a thread of its own. It is saved whole or not
//! at all, and it ends even when whoever asked for it is gone (docs/SECURITY.md, 10).

mod secret;

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, bail};
pub use rusqlite as sqlite;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
pub use rusqlite::{OptionalExtension, Transaction, params};
pub use secret::{Seal, Secret, hash, hash_bytes, new_id, random};

/// In seconds.
pub const DAY: i64 = 86400;

/// One per version. A file that has gone out never changes: the next one is added.
const SCHEMA: [&str; 2] = [include_str!("schema.sql"), include_str!("version_2.sql")];

#[derive(Clone)]
pub struct Store(Arc<Mutex<Connection>>);

impl Store {
    pub fn open(file: &Path) -> Result<Self> {
        let c = Connection::open(file).with_context(|| format!("opening {}", file.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600))?;
        }
        Self::ready(c)
    }

    /// For tests: gone when dropped.
    pub fn memory() -> Result<Self> {
        Self::ready(Connection::open_with_flags(":memory:", OpenFlags::default())?)
    }

    fn ready(mut c: Connection) -> Result<Self> {
        c.busy_timeout(Duration::from_secs(5))?;
        // FULL: what was answered as done is still there after a power cut.
        c.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;
             PRAGMA trusted_schema = OFF; PRAGMA secure_delete = ON;",
        )?;
        let t = c.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let have: u32 = t.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let Some(missing) = SCHEMA.get(have as usize..) else {
            bail!(
                "the database is version {have}, this program knows {}: not touching it",
                SCHEMA.len()
            )
        };
        for step in missing {
            t.execute_batch(step)?;
        }
        t.pragma_update(None, "user_version", SCHEMA.len() as u32)?;
        t.commit()?;
        Ok(Store(Arc::new(Mutex::new(c))))
    }

    /// Everything `f` does, or nothing.
    pub async fn change<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction) -> Result<T> + Send + 'static,
    {
        let c = self.0.clone();
        let work = move || {
            // A panic inside rolled its transaction back, so the connection is fine.
            let mut c = c.lock().unwrap_or_else(PoisonError::into_inner);
            let t = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let r = f(&t)?;
            t.commit().context("saving")?;
            Ok(r)
        };
        tokio::task::spawn_blocking(work)
            .await
            .context("a change panicked; nothing of it was saved")?
    }
}

/// What a line in the log is about. The owner can look at one kind only, and other programs read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    SignIn,
    Refused,
    /// Passwords, keys, codes, and the links that change them.
    Ways,
    People,
    Apps,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::SignIn, Kind::Refused, Kind::Ways, Kind::People, Kind::Apps];

    pub fn name(self) -> &'static str {
        match self {
            Kind::SignIn => "signin",
            Kind::Refused => "refused",
            Kind::Ways => "ways",
            Kind::People => "people",
            Kind::Apps => "apps",
        }
    }
}

/// A line in the owner's log, in the same transaction as what it tells.
pub fn note(t: &Transaction, now: i64, who: &str, kind: Kind, what: &str, place: &str) -> Result<()> {
    t.execute(
        "INSERT INTO log (at, who, kind, what, place) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![now, who, kind.name(), what, place],
    )?;
    Ok(())
}

/// The same, and the owner gets a notice; not about the same thing again within an hour.
pub fn ring(t: &Transaction, now: i64, who: &str, kind: Kind, what: &str, place: &str) -> Result<()> {
    t.execute(
        "INSERT INTO log (at, who, kind, what, place, ring) VALUES (?1, ?2, ?3, ?4, ?5,
           NOT EXISTS (SELECT 1 FROM log WHERE at > ?1 - 3600 AND ring AND who = ?2 AND what = ?4))",
        params![now, who, kind.name(), what, place],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn lines(s: &Store) -> i64 {
        s.change(|t| Ok(t.query_row("SELECT count(*) FROM log", [], |r| r.get(0))?))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn all_or_nothing() {
        let s = Store::memory().unwrap();
        let failed: Result<()> = s
            .change(|t| {
                note(t, 1, "a", Kind::People, "half", "")?;
                bail!("no")
            })
            .await;
        assert!(failed.is_err());
        let broke: Result<()> = s
            .change(|t| {
                note(t, 1, "a", Kind::People, "half", "")?;
                panic!("in the middle")
            })
            .await;
        assert!(broke.is_err());
        assert_eq!(lines(&s).await, 0);
        s.change(|t| note(t, 1, "a", Kind::People, "whole", "")).await.unwrap();
        assert_eq!(lines(&s).await, 1);
    }

    #[tokio::test]
    async fn who_hangs_up_does_not_stop_it() {
        let s = Store::memory().unwrap();
        let slow = s.change(|t| {
            std::thread::sleep(Duration::from_millis(120));
            note(t, 1, "a", Kind::People, "whole", "")
        });
        let gone = tokio::time::timeout(Duration::from_millis(20), slow).await;
        assert!(gone.is_err());
        assert_eq!(lines(&s).await, 1);
    }

    #[tokio::test]
    async fn an_older_database_is_brought_along() {
        let f = std::env::temp_dir().join(format!("porter-{}.db", new_id().unwrap()));
        let c = Connection::open(&f).unwrap();
        c.execute_batch(SCHEMA[0]).unwrap();
        c.pragma_update(None, "user_version", 1).unwrap();
        c.execute_batch("INSERT INTO people (id, name, state, created) VALUES ('a', 'ana', 'active', 0)")
            .unwrap();
        drop(c);
        for _ in 0..2 {
            let s = Store::open(&f).unwrap();
            let q = "INSERT OR IGNORE INTO backup_emails (person, email) SELECT id, 'a@example.net' FROM people";
            s.change(|t| Ok(t.execute(q, [])?)).await.unwrap();
            let n = s.change(|t| Ok(t.query_row("SELECT count(*) FROM backup_emails", [], |r| r.get::<_, i64>(0))?));
            assert_eq!(n.await.unwrap(), 1);
        }
        for end in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{end}", f.display()));
        }
    }

    #[tokio::test]
    async fn a_newer_database_is_left_alone() {
        let f = std::env::temp_dir().join(format!("porter-{}.db", new_id().unwrap()));
        let s = Store::open(&f).unwrap();
        s.change(|t| note(t, 1, "a", Kind::People, "kept", "")).await.unwrap();
        drop(s);
        assert_eq!(lines(&Store::open(&f).unwrap()).await, 1);
        let c = Connection::open(&f).unwrap();
        c.pragma_update(None, "user_version", 99).unwrap();
        drop(c);
        assert!(Store::open(&f).is_err());
        for end in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{end}", f.display()));
        }
    }
}
