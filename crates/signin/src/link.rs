// SPDX-License-Identifier: AGPL-3.0-or-later
//! Links sent by mail or shown once. Looking changes nothing; only `take` uses one up (11), and what
//! it is for is part of finding it (12).

use anyhow::Result;
use store::{OptionalExtension, Secret, Transaction, params};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Invite,
    ConfirmEmail,
    ConfirmBackup,
    NewPassword,
    /// Takes away second factors that were lost.
    Recover,
}

impl Purpose {
    fn name(self) -> &'static str {
        match self {
            Purpose::Invite => "invite",
            Purpose::ConfirmEmail => "email",
            Purpose::ConfirmBackup => "backup",
            Purpose::NewPassword => "password",
            Purpose::Recover => "recover",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Link {
    /// A person's or an invite's id.
    pub about: String,
    pub data: String,
}

/// A newer one of the same kind replaces the older.
pub fn make(t: &Transaction, p: Purpose, about: &str, data: &str, until: i64) -> Result<Secret> {
    let s = Secret::new()?;
    t.execute(
        "DELETE FROM links WHERE purpose = ?1 AND about = ?2",
        params![p.name(), about],
    )?;
    t.execute(
        "INSERT INTO links (hash, purpose, about, data, until) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![s.hash(), p.name(), about, data, until],
    )?;
    Ok(s)
}

/// Is there one that lasts beyond `after`?
pub fn pending(t: &Transaction, p: Purpose, about: &str, after: i64) -> Result<bool> {
    let q = "SELECT count(*) FROM links WHERE purpose = ?1 AND about = ?2 AND until > ?3";
    let n: i64 = t.query_row(q, params![p.name(), about, after], |r| r.get(0))?;
    Ok(n > 0)
}

/// For showing the page.
pub fn look(t: &Transaction, p: Purpose, code: &str, now: i64) -> Result<Option<Link>> {
    let q = "SELECT about, data FROM links WHERE hash = ?1 AND purpose = ?2 AND until > ?3";
    one(t, q, p, code, now)
}

/// When its form is sent. In the same transaction as what it allows.
pub fn take(t: &Transaction, p: Purpose, code: &str, now: i64) -> Result<Option<Link>> {
    let q = "DELETE FROM links WHERE hash = ?1 AND purpose = ?2 AND until > ?3 RETURNING about, data";
    one(t, q, p, code, now)
}

fn one(t: &Transaction, q: &str, p: Purpose, code: &str, now: i64) -> Result<Option<Link>> {
    let read = |r: &store::sqlite::Row| {
        Ok(Link {
            about: r.get(0)?,
            data: r.get(1)?,
        })
    };
    let found = t.query_row(q, params![store::hash(code), p.name(), now], read);
    Ok(found.optional()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn once_and_only_for_its_purpose() {
        let s = store::Store::memory().unwrap();
        s.change(|t| {
            let c = make(t, Purpose::ConfirmEmail, "ana", "ana@example.org", 100)?;
            let c = c.expose();
            assert!(look(t, Purpose::NewPassword, c, 1)?.is_none());
            assert!(take(t, Purpose::NewPassword, c, 1)?.is_none());
            for _ in 0..3 {
                assert!(look(t, Purpose::ConfirmEmail, c, 1)?.is_some(), "a mail scanner");
            }
            assert!(take(t, Purpose::ConfirmEmail, c, 100)?.is_none(), "too late");
            let l = take(t, Purpose::ConfirmEmail, c, 99)?.unwrap();
            assert_eq!((l.about.as_str(), l.data.as_str()), ("ana", "ana@example.org"));
            assert!(take(t, Purpose::ConfirmEmail, c, 99)?.is_none(), "twice");

            let old = make(t, Purpose::NewPassword, "ana", "", 100)?;
            let new = make(t, Purpose::NewPassword, "ana", "", 100)?;
            assert!(look(t, Purpose::NewPassword, old.expose(), 1)?.is_none());
            assert!(look(t, Purpose::NewPassword, new.expose(), 1)?.is_some());
            Ok(())
        })
        .await
        .unwrap();
    }
}
