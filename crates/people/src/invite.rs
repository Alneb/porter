// SPDX-License-Identifier: AGPL-3.0-or-later
//! Invites (docs/INVITES.md). Sent by mail: that address belongs to the account. A bare link: an
//! address is optional, and not confirmed until its own mail is answered.

use anyhow::Result;
use signin::link::{self, Purpose};
use store::{Kind, OptionalExtension, Secret, Transaction, note, params, ring};

use crate::{By, No, good_email, good_name};

#[derive(Debug, Clone)]
pub struct New<'a> {
    pub label: &'a str,
    pub email: Option<&'a str>,
    pub groups: &'a [String],
    /// Of these, those where one factor is enough.
    pub eased: &'a [String],
    /// The account they have in a helper's app already: for one person only.
    pub known_as: Option<&'a str>,
    pub places: u32,
    /// Who comes waits for the owner's yes.
    pub ask: bool,
    pub person_until: Option<i64>,
    pub until: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub id: String,
    pub label: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub eased: Vec<String>,
    pub known_as: Option<String>,
    pub places: u32,
    pub ask: bool,
    pub person_until: Option<i64>,
    pub by: String,
    pub until: i64,
}

/// `may`: the groups an invite may give; anything else is refused, whatever the form said.
pub fn make(t: &Transaction, by: By, new: &New, may: &[String], now: i64) -> Result<Secret> {
    if new.email.is_some_and(|e| !good_email(e)) {
        return Err(No::BadEmail.into());
    }
    let one_line = |g: &String| !g.contains('\n');
    if new.groups.is_empty() || !new.groups.iter().all(|g| may.contains(g) && one_line(g)) {
        anyhow::bail!("an invite for a group it may not give");
    }
    // One address is one person, and so is one account.
    let places = if new.email.is_some() || new.known_as.is_some() {
        1
    } else {
        new.places.clamp(1, 100)
    };
    // Never longer than the access it gives.
    let until = new.person_until.map_or(new.until, |p| p.min(new.until));
    let id = store::new_id()?;
    t.execute(
        "INSERT INTO invites (id, label, email, groups, places, ask, person_until, by, created, until, eased, known_as)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            id,
            new.label,
            new.email,
            new.groups.join("\n"),
            places,
            new.ask,
            new.person_until,
            by.id,
            now,
            until,
            new.eased.join("\n"),
            new.known_as
        ],
    )?;
    note(t, now, by.id, Kind::People, &format!("made the invite {id}"), by.place)?;
    link::make(t, Purpose::Invite, &id, "", until)
}

fn get(t: &Transaction, id: &str, now: i64) -> Result<Option<Invite>> {
    let q = "SELECT label, email, groups, places, ask, person_until, by, until, eased, known_as FROM invites
             WHERE id = ?1 AND places > 0 AND until > ?2";
    let lines = |s: String| s.lines().map(String::from).collect();
    let found = t.query_row(q, params![id, now], |r| {
        Ok(Invite {
            id: id.into(),
            label: r.get(0)?,
            email: r.get(1)?,
            groups: lines(r.get(2)?),
            places: r.get(3)?,
            ask: r.get(4)?,
            person_until: r.get(5)?,
            by: r.get(6)?,
            until: r.get(7)?,
            eased: lines(r.get(8)?),
            known_as: r.get(9)?,
        })
    });
    Ok(found.optional()?)
}

/// For the page. Changes nothing.
pub fn look(t: &Transaction, code: &str, now: i64) -> Result<Option<Invite>> {
    match link::look(t, Purpose::Invite, code, now)? {
        Some(l) => get(t, &l.about, now),
        None => Ok(None),
    }
}

pub fn open(t: &Transaction, now: i64) -> Result<Vec<Invite>> {
    let mut q = t.prepare("SELECT id FROM invites WHERE places > 0 AND until > ?1 ORDER BY created")?;
    let ids: Vec<String> = q.query_map([now], |r| r.get(0))?.collect::<Result<_, _>>()?;
    let found = ids.iter().map(|id| get(t, id, now));
    Ok(found.collect::<Result<Vec<_>>>()?.into_iter().flatten().collect())
}

/// Accounts from before that are meant for somebody else than `id`, or for whoever opens an invite.
pub fn chosen(t: &Transaction, id: &str, now: i64) -> Result<Vec<String>> {
    let mut q = t.prepare(
        "SELECT known_as FROM people WHERE known_as IS NOT NULL AND id <> ?1 AND state <> 'removed'
         UNION SELECT known_as FROM invites WHERE known_as IS NOT NULL AND places > 0 AND until > ?2",
    )?;
    let all = q.query_map(params![id, now], |r| r.get(0))?;
    Ok(all.collect::<Result<_, _>>()?)
}

pub fn close(t: &Transaction, by: By, id: &str, now: i64) -> Result<()> {
    if t.execute("UPDATE invites SET places = 0 WHERE id = ?1 AND places > 0", [id])? != 1 {
        return Err(No::Link.into());
    }
    t.execute("DELETE FROM links WHERE purpose = 'invite' AND about = ?1", [id])?;
    note(
        t,
        now,
        by.id,
        Kind::People,
        &format!("closed the invite {id}"),
        by.place,
    )
}

/// The old link stops working.
pub fn new_link(t: &Transaction, by: By, id: &str, now: i64) -> Result<Secret> {
    let i = get(t, id, now)?.ok_or(No::Link)?;
    note(
        t,
        now,
        by.id,
        Kind::People,
        &format!("made a new link for the invite {id}"),
        by.place,
    )?;
    link::make(t, Purpose::Invite, id, "", i.until)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Came {
    pub id: String,
    pub waits: bool,
    /// A mail to it must be answered before it counts.
    pub confirm: Option<String>,
}

/// What the form said.
#[derive(Debug, Clone, Copy)]
pub struct Form<'a> {
    pub name: &'a str,
    pub email: Option<&'a str>,
    pub password_hash: &'a str,
}

/// The form was sent. One change: the place, the account and what it may open, or nothing.
pub fn accept(t: &Transaction, code: &str, form: Form, place: &str, now: i64) -> Result<Came> {
    let Form {
        name,
        email: typed_email,
        password_hash,
    } = form;
    let i = look(t, code, now)?.ok_or(No::Link)?;
    if !good_name(name) {
        return Err(No::BadName.into());
    }
    let typed = typed_email.map(str::trim).filter(|e| !e.is_empty());
    if i.email.is_none() && typed.is_some_and(|e| !good_email(e)) {
        return Err(No::BadEmail.into());
    }
    // What the form says does not matter when the invite was sent to an address. Neither counts yet: an invite
    // can be passed on, and then the address is somebody else's.
    let email = i.email.as_deref().or(typed);
    let place_left = t.execute(
        "UPDATE invites SET places = places - 1 WHERE id = ?1 AND places > 0 AND until > ?2",
        params![i.id, now],
    )?;
    if place_left != 1 {
        return Err(No::Link.into());
    }
    if i.places == 1 {
        link::take(t, Purpose::Invite, code, now)?;
    }
    let id = store::new_id()?;
    let state = if i.ask { "waiting" } else { "active" };
    let made = t.execute(
        "INSERT INTO people (id, name, email, password, password_at, linked_at, state, invite, created, until, known_as)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7, ?5, ?8, ?9) ON CONFLICT (name) DO NOTHING",
        params![id, name, email, password_hash, now, state, i.id, i.person_until, i.known_as],
    )?;
    if made != 1 {
        return Err(No::NameTaken.into());
    }
    for g in &i.groups {
        let q = "INSERT INTO groups (person, name, one_ok) VALUES (?1, ?2, ?3)";
        t.execute(q, params![id, g, i.eased.contains(g)])?;
    }
    let waits = if i.ask { " and waits for your yes" } else { "" };
    let what = format!("made an account with the invite {}{waits}", i.id);
    ring(t, now, &id, Kind::People, &what, place)?;
    let confirm = email.map(String::from);
    Ok(Came {
        id,
        waits: i.ask,
        confirm,
    })
}
