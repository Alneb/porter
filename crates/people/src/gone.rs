// SPDX-License-Identifier: AGPL-3.0-or-later
//! What happens in the apps to what a removed person had there. porter does nothing in an app itself: it keeps a list
//! for its helpers, and what each app's helper says of it.

use std::collections::BTreeSet;

use anyhow::Result;
use store::{Kind, OptionalExtension, Transaction, note, params};

use crate::{By, No};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// Locked, with everything kept: it can be undone in the app.
    Archive,
    Delete,
}

impl How {
    fn name(self) -> &'static str {
        match self {
            How::Archive => "archive",
            How::Delete => "delete",
        }
    }

    fn of(name: &str) -> Self {
        // Whatever is not understood must not delete anything.
        if name == "delete" { How::Delete } else { How::Archive }
    }
}

#[derive(Debug, Clone)]
pub struct Gone {
    pub id: String,
    pub name: String,
    /// Their account in the helper's app before they came here.
    pub known_as: Option<String>,
    /// All they were in, with what those included.
    pub groups: Vec<String>,
    /// All they were ever in, also what was taken from them before.
    pub held: BTreeSet<String>,
    pub how: How,
    pub at: i64,
    pub said: Vec<Said>,
}

/// An app's last word, about how it is to be now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    pub app: String,
    pub done: bool,
    /// Why not, or something to know.
    pub text: String,
}

impl Gone {
    pub fn done_in(&self, app: &str) -> bool {
        self.said.iter().any(|s| s.app == app && s.done)
    }
}

/// While their groups are still there.
pub(crate) fn remember(t: &Transaction, id: &str, how: How, now: i64) -> Result<()> {
    let groups = store::groups::Groups::read(t, id)?.that_open().join("\n");
    t.execute(
        "INSERT INTO gone (person, how, at, groups, known_as) SELECT id, ?2, ?3, ?4, known_as FROM people WHERE id = ?1",
        params![id, how.name(), now, groups],
    )?;
    Ok(())
}

/// The last one removed first. Who was removed before there was this list is not in it.
pub fn all(t: &Transaction) -> Result<Vec<Gone>> {
    let mut q = t.prepare(
        "SELECT p.id, p.name, g.known_as, g.groups, g.how, g.at FROM gone g JOIN people p ON p.id = g.person
         ORDER BY g.at DESC, p.name",
    )?;
    let all = q.query_map([], |r| {
        Ok(Gone {
            id: r.get(0)?,
            name: r.get(1)?,
            known_as: r.get(2)?,
            groups: r.get::<_, String>(3)?.lines().map(Into::into).collect(),
            held: BTreeSet::new(),
            how: How::of(&r.get::<_, String>(4)?),
            at: r.get(5)?,
            said: Vec::new(),
        })
    })?;
    let mut all = all.collect::<Result<Vec<_>, _>>()?;
    let mut q = t.prepare("SELECT app, done, text FROM gone_apps WHERE person = ?1 AND how = ?2 ORDER BY app")?;
    for g in &mut all {
        let said = q.query_map([&g.id, g.how.name()], |r| {
            Ok(Said {
                app: r.get(0)?,
                done: r.get(1)?,
                text: r.get(2)?,
            })
        })?;
        g.said = said.collect::<Result<_, _>>()?;
        g.held = store::groups::held(t, &g.id)?;
    }
    Ok(all)
}

/// What an app's helper did, or why it could not. `false`: nobody of that name is to go in that way (any more), so
/// nothing is remembered: the owner may have changed it meanwhile.
pub fn said(t: &Transaction, name: &str, how: How, s: &Said, now: i64) -> Result<bool> {
    let q = "SELECT p.id FROM gone g JOIN people p ON p.id = g.person WHERE p.name = ?1 AND g.how = ?2";
    let id: Option<String> = t.query_row(q, [name, how.name()], |r| r.get(0)).optional()?;
    let Some(id) = id else {
        return Ok(false);
    };
    // Done stays done; the same error every minute is one line.
    let n = t.execute(
        "INSERT INTO gone_apps (person, app, how, done, text, at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (person, app) DO UPDATE SET how = ?3, done = ?4, text = ?5, at = ?6
         WHERE how <> ?3 OR (NOT done AND (?4 OR text <> ?5))",
        params![id, s.app, how.name(), s.done, s.text, now],
    )?;
    if n == 1 {
        let what = match (s.done, how) {
            (true, How::Archive) => format!("{}: {id} is locked there", s.app),
            (true, How::Delete) => format!("{}: {id} is deleted there", s.app),
            (false, _) => format!("{}: could not end {id}: {}", s.app, s.text),
        };
        note(t, now, "", Kind::People, &what, "")?;
    }
    Ok(true)
}

/// Archived first, now to be deleted: every app has it to do again.
pub fn delete(t: &Transaction, by: By, id: &str, now: i64) -> Result<()> {
    let q = "UPDATE gone SET how = 'delete' WHERE person = ?1 AND how = 'archive'";
    if t.execute(q, [id])? != 1 {
        return Err(No::Person.into());
    }
    let what = format!("what {id} had in the apps is to be deleted");
    note(t, now, by.id, Kind::People, &what, by.place)
}
