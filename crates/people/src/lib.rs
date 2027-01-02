// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who there is, and what happens to them. Each function is one change, run in the caller's
//! transaction together with its line in the log (docs/SECURITY.md, 10 and 13).

pub mod about;
pub mod backup;
pub mod gone;
pub mod invite;
pub mod listed;

use std::fmt;

use crate::gone::How;
use anyhow::Result;
use signin::link::{self, Purpose};
use signin::{session, tries};
use store::groups::Groups;
use store::sqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use store::{Kind, OptionalExtension, Transaction, note, params, ring};

/// What a visitor may be told. Anything else is an error for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum No {
    /// Used, closed, too late, or never there: not said which.
    Link,
    BadName,
    NameTaken,
    BadEmail,
    BadField,
    /// Nobody of that id, or not in a state for this.
    Person,
    /// Not to oneself: the owner would lock themselves out.
    Yourself,
}

impl fmt::Display for No {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for No {}

/// Who does it, from where: for the log.
#[derive(Debug, Clone, Copy)]
pub struct By<'a> {
    pub id: &'a str,
    pub place: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Joined, and waits for the owner's yes.
    Waiting,
    Active,
    Paused,
    Removed,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Waiting => "waiting",
            State::Active => "active",
            State::Paused => "paused",
            State::Removed => "removed",
        }
    }
}

impl ToSql for State {
    fn to_sql(&self) -> store::sqlite::Result<ToSqlOutput<'_>> {
        self.name().to_sql()
    }
}

/// A word that is none of these is an error, never a guess.
impl FromSql for State {
    fn column_result(v: ValueRef<'_>) -> FromSqlResult<Self> {
        let word = v.as_str()?;
        let all = [State::Waiting, State::Active, State::Paused, State::Removed];
        all.into_iter()
            .find(|s| s.name() == word)
            .ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub id: String,
    pub name: String,
    pub email: Option<String>,
    pub email_ok: bool,
    pub state: State,
    pub until: Option<i64>,
    /// Signed out everywhere, last.
    pub out_at: i64,
    /// Came with an invite.
    pub guest: bool,
    /// The configuration means this person by their name.
    pub configured: bool,
    pub groups: Groups,
    /// Their account in a helper's app from before, by its name there.
    pub known_as: Option<String>,
    pub about: about::About,
}

impl Person {
    /// The address porter vouches for: one they have answered from. Apps find accounts by it.
    pub fn sure_email(&self) -> Option<&str> {
        self.email.as_deref().filter(|_| self.email_ok)
    }

    /// Let in, not paused, not over.
    pub fn active(&self, now: i64) -> bool {
        self.state == State::Active && self.until.is_none_or(|u| u > now)
    }

    /// How others see them.
    pub fn shown(&self) -> &str {
        self.about.get("name").unwrap_or(&self.name)
    }
}

/// The language of the pages they see, for mails that go out by themselves.
pub fn speaks(t: &Transaction, id: &str, lang: &str) -> Result<()> {
    t.execute(
        "UPDATE people SET lang = ?2 WHERE id = ?1 AND lang IS NOT ?2",
        [id, lang],
    )?;
    Ok(())
}

/// None: nothing is known of it yet.
pub fn lang(t: &Transaction, id: &str) -> Result<Option<String>> {
    let q = "SELECT lang FROM people WHERE id = ?1";
    Ok(t.query_row(q, [id], |r| r.get(0)).optional()?.flatten())
}

pub fn get(t: &Transaction, id: &str) -> Result<Option<Person>> {
    let p = t
        .prepare_cached(
            "SELECT name, email, email_ok, state, until, out_at, invite IS NOT NULL, known_as, listed = 1
             FROM people WHERE id = ?1",
        )?
        .query_row([id], |r| {
            Ok(Person {
                id: id.into(),
                name: r.get(0)?,
                email: r.get(1)?,
                email_ok: r.get(2)?,
                state: r.get(3)?,
                until: r.get(4)?,
                out_at: r.get(5)?,
                guest: r.get(6)?,
                configured: r.get(8)?,
                groups: Groups::default(),
                known_as: r.get(7)?,
                about: about::About::new(),
            })
        })
        .optional()?;
    let Some(mut p) = p else { return Ok(None) };
    p.groups = Groups::read(t, id)?;
    p.about = about::of(t, id)?;
    Ok(Some(p))
}

pub fn all(t: &Transaction) -> Result<Vec<Person>> {
    let mut q = t.prepare_cached("SELECT id FROM people ORDER BY name")?;
    let ids: Vec<String> = q.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    let found = ids.iter().map(|id| get(t, id));
    Ok(found.collect::<Result<Vec<_>>>()?.into_iter().flatten().collect())
}

/// Small letters, digits, and `-_.` inside: what every app takes as a name.
pub fn good_name(name: &str) -> bool {
    let b = name.as_bytes();
    let plain = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (2..=32).contains(&b.len())
        && b.iter().all(|c| plain(c) || b"-_.".contains(c))
        && b.first().is_some_and(plain)
        && b.last().is_some_and(plain)
}

/// Enough to catch slips, and nothing that could add a header or a second address.
pub fn good_email(email: &str) -> bool {
    let odd = |c: char| c.is_whitespace() || c.is_control() || "<>,;:\"()[]\\".contains(c);
    let Some((name, host)) = email.split_once('@') else {
        return false;
    };
    let dots = host.contains('.') && !host.contains("..") && !host.contains('@');
    let ends = !host.starts_with(['.', '-']) && !host.ends_with(['.', '-']);
    (3..=254).contains(&email.len()) && !name.is_empty() && dots && ends && !email.contains(odd)
}

pub const PASSWORD: std::ops::RangeInclusive<usize> = 10..=256;

pub fn good_password(password: &str) -> bool {
    PASSWORD.contains(&password.chars().count())
}

/// Ends every way in that they have now. In the same change as what makes it necessary, so that
/// coming back later does not bring old sessions back.
fn shut(t: &Transaction, id: &str, now: i64) -> Result<()> {
    session::end_all(t, id, None, now)?;
    t.execute("DELETE FROM tokens WHERE person = ?1", [id])?;
    t.execute("DELETE FROM links WHERE about = ?1", [id])?;
    t.execute("DELETE FROM known WHERE person = ?1", [id])?;
    Ok(())
}

fn change_state(t: &Transaction, id: &str, from: &[State], to: State) -> Result<()> {
    let mut q = t.prepare_cached("UPDATE people SET state = ?3 WHERE id = ?1 AND state = ?2")?;
    for f in from {
        if q.execute(params![id, f, to])? == 1 {
            return Ok(());
        }
    }
    Err(No::Person.into())
}

pub fn pause(t: &Transaction, by: By, id: &str, now: i64) -> Result<()> {
    if by.id == id {
        return Err(No::Yourself.into());
    }
    change_state(t, id, &[State::Active], State::Paused)?;
    shut(t, id, now)?;
    note(t, now, by.id, Kind::People, &format!("paused {id}"), by.place)
}

pub fn resume(t: &Transaction, by: By, id: &str, now: i64) -> Result<()> {
    change_state(t, id, &[State::Paused], State::Active)?;
    note(t, now, by.id, Kind::People, &format!("let {id} back in"), by.place)
}

/// The owner's yes to somebody who waits.
pub fn let_in(t: &Transaction, by: By, id: &str, now: i64) -> Result<()> {
    change_state(t, id, &[State::Waiting], State::Active)?;
    note(t, now, by.id, Kind::People, &format!("let {id} in"), by.place)
}

/// Nothing works from here on. The row stays, so the name cannot be taken by somebody who would then
/// inherit their accounts in the apps.
///
/// `how`: what the apps do. Somebody still waiting was in none of them, so there is nothing to do.
pub fn remove(t: &Transaction, by: By, id: &str, how: How, now: i64) -> Result<()> {
    if by.id == id {
        return Err(No::Yourself.into());
    }
    let waiting = get(t, id)?.is_some_and(|p| p.state == State::Waiting);
    end(t, id, (!waiting).then_some(how), now)?;
    note(t, now, by.id, Kind::People, &format!("removed {id}"), by.place)
}

/// By themselves. The owner hears of it: what they had inside the apps is locked, and only the owner can delete it.
pub fn leave(t: &Transaction, by: By, now: i64) -> Result<()> {
    end(t, by.id, Some(How::Archive), now)?;
    let what = "deleted their own account; what they had inside the apps is kept, see People, Removed";
    ring(t, now, by.id, Kind::People, what, by.place)
}

fn end(t: &Transaction, id: &str, how: Option<How>, now: i64) -> Result<()> {
    change_state(t, id, &[State::Active, State::Paused, State::Waiting], State::Removed)?;
    if let Some(how) = how {
        gone::remember(t, id, how, now)?;
    }
    shut(t, id, now)?;
    // Their address may come back with another invite.
    t.execute(
        "UPDATE people SET password = NULL, email = NULL, email_ok = 0, until = NULL WHERE id = ?1",
        [id],
    )?;
    t.execute("DELETE FROM about WHERE person = ?1", [id])?;
    t.execute("DELETE FROM backup_emails WHERE person = ?1", [id])?;
    t.execute("DELETE FROM groups WHERE person = ?1", [id])?;
    t.execute("DELETE FROM keys WHERE person = ?1", [id])?;
    t.execute("DELETE FROM codes WHERE person = ?1", [id])?;
    t.execute("DELETE FROM touches WHERE person = ?1", [id])?;
    Ok(())
}

/// A new one from the pages. Every other session and all app tokens end (15); second factors stay as they are (16).
pub fn set_password(t: &Transaction, by: By, hash: &str, keep: &str, now: i64) -> Result<()> {
    write_password(t, by.id, hash, now)?;
    session::end_all(t, by.id, Some(keep), now)?;
    note(t, now, by.id, Kind::Ways, "changed the password", by.place)
}

fn write_password(t: &Transaction, id: &str, hash: &str, now: i64) -> Result<()> {
    let n = t.execute(
        "UPDATE people SET password = ?2, password_at = ?3 WHERE id = ?1 AND state = 'active'",
        params![id, hash, now],
    )?;
    if n != 1 {
        return Err(No::Person.into());
    }
    // Whoever knew the old one may have asked for another email, or made a token.
    t.execute("DELETE FROM links WHERE about = ?1 AND purpose <> 'invite'", [id])?;
    t.execute("DELETE FROM known WHERE person = ?1", [id])?;
    t.execute("DELETE FROM tokens WHERE person = ?1", [id])?;
    // They may also have used up the day's codes.
    tries::forget(t, id)
}

/// With a link. It is used up only if the password is saved: both or neither.
pub fn reset(t: &Transaction, code: &str, hash: &str, place: &str, now: i64) -> Result<String> {
    let l = link::take(t, Purpose::NewPassword, code, now)?.ok_or(No::Link)?;
    write_password(t, &l.about, hash, now)?;
    session::end_all(t, &l.about, None, now)?;
    t.execute("UPDATE people SET linked_at = ?2 WHERE id = ?1", params![l.about, now])?;
    note(t, now, &l.about, Kind::Ways, "set a new password with a link", place)?;
    Ok(l.about)
}

/// With a link: every second factor goes, every session ends. The password stays and is asked next.
pub fn recover(t: &Transaction, code: &str, place: &str, now: i64) -> Result<String> {
    let l = link::take(t, Purpose::Recover, code, now)?.ok_or(No::Link)?;
    if get(t, &l.about)?.is_none_or(|p| p.state != State::Active) {
        return Err(No::Person.into());
    }
    t.execute("DELETE FROM codes WHERE person = ?1", [&l.about])?;
    t.execute("DELETE FROM touches WHERE person = ?1", [&l.about])?;
    t.execute("DELETE FROM keys WHERE person = ?1", [&l.about])?;
    t.execute("UPDATE people SET linked_at = ?2 WHERE id = ?1", params![l.about, now])?;
    t.execute("DELETE FROM tokens WHERE person = ?1", [&l.about])?;
    t.execute("DELETE FROM links WHERE about = ?1 AND purpose <> 'invite'", [&l.about])?;
    // Nobody could answer it any more.
    t.execute("DELETE FROM switching WHERE person = ?1 AND ask = 'key'", [&l.about])?;
    session::end_all(t, &l.about, None, now)?;
    note(
        t,
        now,
        &l.about,
        Kind::Ways,
        "removed every second factor with a link",
        place,
    )?;
    Ok(l.about)
}

/// Since a link let them choose their password, in seconds. Such a link shows that the owner or
/// their mailbox stands behind them.
pub fn since_link(t: &Transaction, id: &str, now: i64) -> Result<Option<i64>> {
    let at: Option<i64> = t.query_row("SELECT linked_at FROM people WHERE id = ?1", [id], |r| r.get(0))?;
    Ok(at.map(|at| now - at))
}

/// Whom to send a link for a new password, and where: only addresses that somebody has answered from.
/// The page says the same whether this finds anybody or not.
pub fn for_reset(t: &Transaction, name_or_email: &str) -> Result<Option<(String, Vec<String>)>> {
    let find = |q: &str| {
        let mut q = t.prepare_cached(q)?;
        let found = q.query_map([name_or_email.trim()], |r| r.get(0))?;
        anyhow::Ok(only(found.collect::<Result<Vec<String>, _>>()?))
    };
    let main = "SELECT id FROM people WHERE state = 'active' AND (name = ?1 OR (email = ?1 AND email_ok = 1))";
    // Somebody's main address may be a backup of others: it stands for its owner.
    let backup = "SELECT p.id FROM backup_emails b JOIN people p ON p.id = b.person
                  WHERE b.email = ?1 AND b.ok = 1 AND p.state = 'active'
                    AND NOT EXISTS (SELECT 1 FROM people WHERE name = ?1 OR (email = ?1 AND email_ok = 1))";
    let id = match find(main)? {
        Some(id) => id,
        None => match find(backup)? {
            Some(id) => id,
            None => return Ok(None),
        },
    };
    let to = backup::mailboxes(t, &id)?;
    Ok(Some((id, to)).filter(|(_, to)| !to.is_empty()))
}

/// A name can be somebody else's address: then it is nobody's.
fn only<T>(mut found: Vec<T>) -> Option<T> {
    found.pop().filter(|_| found.is_empty())
}

/// Somebody as they sign in.
#[derive(Clone)]
pub struct Named {
    pub id: String,
    pub password: Option<String>,
    pub state: State,
}

/// By name or confirmed address.
pub fn named(t: &Transaction, name: &str) -> Result<Option<Named>> {
    let mut q = t.prepare_cached(
        "SELECT id, password, state FROM people
         WHERE state <> 'removed' AND (until IS NULL OR until > unixepoch()) AND (name = ?1 OR (email = ?1 AND email_ok = 1)) LIMIT 2",
    )?;
    let found = q.query_map([name], |r| {
        Ok(Named {
            id: r.get(0)?,
            password: r.get(1)?,
            state: r.get(2)?,
        })
    })?;
    let found = found.collect::<Result<Vec<_>, _>>()?;
    Ok(only(found))
}

/// Another address for `who`. `true`: they have a confirmed one, which stays until the new one has
/// answered; otherwise the new one is written down now, unconfirmed.
pub fn new_email(t: &Transaction, by: By, who: &str, email: &str, now: i64) -> Result<bool> {
    if !good_email(email) {
        return Err(No::BadEmail.into());
    }
    let p = get(t, who)?.filter(|p| p.state == State::Active).ok_or(No::Person)?;
    if !p.email_ok {
        let q = "UPDATE people SET email = ?2 WHERE id = ?1";
        t.execute(q, [who, email])?;
    }
    note(
        t,
        now,
        by.id,
        Kind::Ways,
        &format!("asked for another email for {who}"),
        by.place,
    )?;
    Ok(p.email_ok)
}

/// The link in that mail, when its button is pressed.
pub fn confirm_email(t: &Transaction, code: &str, place: &str, now: i64) -> Result<String> {
    let l = link::take(t, Purpose::ConfirmEmail, code, now)?.ok_or(No::Link)?;
    // The newest one asked for (older links are gone), and nobody else has confirmed it meanwhile.
    let n = t.execute(
        "UPDATE people SET email = ?2, email_ok = 1 WHERE id = ?1 AND state IN ('active', 'waiting')
           AND NOT EXISTS (SELECT 1 FROM people WHERE email = ?2 AND email_ok = 1 AND id <> ?1)",
        params![l.about, l.data],
    )?;
    if n != 1 {
        return Err(No::Link.into());
    }
    t.execute(
        "DELETE FROM backup_emails WHERE person = ?1 AND email = ?2",
        [&l.about, &l.data],
    )?;
    // Sent to the address before.
    let old = "DELETE FROM links WHERE about = ?1 AND purpose IN ('password', 'recover')";
    t.execute(old, [&l.about])?;
    note(t, now, &l.about, Kind::Ways, "confirmed the email", place)?;
    Ok(l.about)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_addresses() {
        for ok in ["ana", "a1", "ana.b-c_d"] {
            assert!(good_name(ok), "{ok}");
        }
        for no in ["", "a", "Ana", "-ana", "ana.", "an a", "ñandu", "a/b", &"a".repeat(33)] {
            assert!(!good_name(no), "{no}");
        }
        for ok in ["ana@example.org", "a.b+c@mail.example.org"] {
            assert!(good_email(ok), "{ok}");
        }
        for no in [
            "",
            "ana",
            "@example.org",
            "ana@example",
            "ana@@example.org",
            "a@b.org\nBcc: x@y.org",
            "a@b.org,c@d.org",
            "<a@b.org>",
            "a@.b.org",
            "a@b..org",
        ] {
            assert!(!good_email(no), "{no}");
        }
        assert!(good_password("ñandú ñandú") && !good_password("ñandúñand"));
    }
}
