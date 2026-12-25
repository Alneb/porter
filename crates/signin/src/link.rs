// SPDX-License-Identifier: AGPL-3.0-or-later
//! Links sent by mail or shown once. Looking changes nothing; only `take` uses one up (11), and what
//! it is for is part of finding it (12).

use anyhow::Result;
use store::{DAY, OptionalExtension, Secret, Transaction, params};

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

/// `data` of a link for a new password that somebody asked for who is not signed in: anybody can.
const ASKED: &str = "asked";
/// One mail in five minutes, and five in a day: a stranger must not fill the mailbox.
const APART: i64 = 300;
const A_DAY: i64 = 5;

/// A newer one of the same kind replaces the older, but not those that were asked for.
pub fn make(t: &Transaction, p: Purpose, about: &str, data: &str, until: i64) -> Result<Secret> {
    let s = Secret::new()?;
    t.execute(
        "DELETE FROM links WHERE purpose = ?1 AND about = ?2 AND data <> ?3",
        params![p.name(), about, ASKED],
    )?;
    add(t, &s, p, about, data, until)?;
    Ok(s)
}

fn add(t: &Transaction, s: &Secret, p: Purpose, about: &str, data: &str, until: i64) -> Result<()> {
    t.execute(
        "INSERT INTO links (hash, purpose, about, data, until) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![s.hash(), p.name(), about, data, until],
    )?;
    Ok(())
}

/// A link for a new password, for whoever says they forgot theirs. It touches no other link: those asked for
/// before and the owner's stay good until a password is set. `None`: enough of them today, or one just now.
pub fn ask(t: &Transaction, person: &str, now: i64) -> Result<Option<Secret>> {
    let q = "SELECT count(*), coalesce(max(until), 0) FROM links
             WHERE purpose = ?1 AND about = ?2 AND data = ?3 AND until > ?4";
    let p = Purpose::NewPassword;
    let read = |r: &store::sqlite::Row| Ok((r.get(0)?, r.get(1)?));
    let (n, last): (i64, i64) = t.query_row(q, params![p.name(), person, ASKED, now], read)?;
    if n >= A_DAY || last > now + DAY - APART {
        return Ok(None);
    }
    let s = Secret::new()?;
    add(t, &s, p, person, ASKED, now + DAY)?;
    Ok(Some(s))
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
