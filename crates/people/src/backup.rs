// SPDX-License-Identifier: AGPL-3.0-or-later
//! Backup emails: where links and warnings go besides the main address, for when its mailbox is lost too. Two people
//! may have the same one, as in a family. Nobody signs in with one.

use anyhow::Result;
use signin::link::{self, Purpose};
use store::{Kind, Transaction, note, params};

use crate::{By, No, State, get, good_email};

const MOST: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    pub email: String,
    pub ok: bool,
}

pub fn of(t: &Transaction, person: &str) -> Result<Vec<Backup>> {
    let mut q = t.prepare_cached("SELECT email, ok FROM backup_emails WHERE person = ?1 ORDER BY email")?;
    let all = q.query_map([person], |r| {
        Ok(Backup {
            email: r.get(0)?,
            ok: r.get(1)?,
        })
    })?;
    Ok(all.collect::<Result<_, _>>()?)
}

/// Every address they have answered from, the main one first.
pub fn mailboxes(t: &Transaction, person: &str) -> Result<Vec<String>> {
    let main = get(t, person)?.and_then(|p| p.sure_email().map(String::from));
    let others = of(t, person)?.into_iter().filter(|b| b.ok).map(|b| b.email);
    Ok(main.into_iter().chain(others).collect())
}

/// Written down; it counts once it has answered. Again: another link.
pub fn add(t: &Transaction, by: By, email: &str, now: i64) -> Result<()> {
    let p = get(t, by.id)?.filter(|p| p.state == State::Active).ok_or(No::Person)?;
    let main = p.email.is_some_and(|e| e.eq_ignore_ascii_case(email));
    let has = of(t, by.id)?;
    let known = has.iter().any(|b| b.email.eq_ignore_ascii_case(email));
    if !good_email(email) || main || (!known && has.len() >= MOST) {
        return Err(No::BadEmail.into());
    }
    t.execute(
        "INSERT OR IGNORE INTO backup_emails (person, email) VALUES (?1, ?2)",
        [by.id, email],
    )?;
    note(t, now, by.id, Kind::Ways, "asked for a backup email", by.place)
}

pub fn remove(t: &Transaction, by: By, email: &str, now: i64) -> Result<()> {
    let q = "DELETE FROM backup_emails WHERE person = ?1 AND email = ?2";
    if t.execute(q, [by.id, email])? != 1 {
        return Err(No::BadEmail.into());
    }
    // One may be on its way there.
    t.execute(
        "DELETE FROM links WHERE about = ?1 AND purpose IN ('password', 'recover', 'backup')",
        [by.id],
    )?;
    note(t, now, by.id, Kind::Ways, "removed a backup email", by.place)
}

/// The link in its mail, when the button is pressed.
pub fn confirm(t: &Transaction, code: &str, place: &str, now: i64) -> Result<String> {
    let l = link::take(t, Purpose::ConfirmBackup, code, now)?.ok_or(No::Link)?;
    // Not one that was removed since.
    let n = t.execute(
        "UPDATE backup_emails SET ok = 1 WHERE person = ?1 AND email = ?2
           AND EXISTS (SELECT 1 FROM people WHERE id = ?1 AND state = 'active')",
        params![l.about, l.data],
    )?;
    if n != 1 {
        return Err(No::Link.into());
    }
    note(t, now, &l.about, Kind::Ways, "confirmed a backup email", place)?;
    Ok(l.about)
}
