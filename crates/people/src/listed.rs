// SPDX-License-Identifier: AGPL-3.0-or-later
//! People written in the configuration. Their groups follow it at every start, except those the owner gives in the pages. Email and password
//! there are the first ones only: afterwards people change their own.

use anyhow::{Context, Result, bail};
use store::{Kind, OptionalExtension, Transaction, note, params};

use crate::{State, good_email, good_name, shut};

#[derive(Debug, Clone)]
pub struct Listed {
    pub name: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
    /// argon2id. None: `porter password` prints a link to choose one.
    pub password_hash: Option<String>,
}

// The column `listed`; 0: never was.
const LISTED: i64 = 1;
const TAKEN_OUT: i64 = 2;
/// Taken out while the owner had them paused, so coming back does not end that.
const OUT_PAUSED: i64 = 3;

pub fn check(all: &[Listed]) -> Result<()> {
    for (i, p) in all.iter().enumerate() {
        if !good_name(&p.name) || all[..i].iter().any(|q| q.name == p.name) {
            bail!("people: {:?} is listed twice, or is no name for an account", p.name);
        }
        if p.email.as_deref().is_some_and(|e| !good_email(e)) || p.groups.iter().any(|g| g.trim().is_empty()) {
            bail!("people: the email or a group of {}", p.name);
        }
        let same = |q: &Listed| {
            q.email.is_some()
                && q.email.as_ref().map(|e| e.to_lowercase()) == p.email.as_ref().map(|e| e.to_lowercase())
        };
        if all[..i].iter().any(same) {
            bail!("people: {} has the email of somebody else in the list", p.name);
        }
        if p.password_hash.as_ref().is_some_and(|h| !h.starts_with("$argon2id$")) {
            bail!("people: the password of {} is not an argon2id hash", p.name);
        }
    }
    Ok(())
}

/// At start: makes who is missing, sets the groups, and pauses who was listed and is not any more. `gives`: the
/// groups of the pages, left as they are.
pub fn follow(t: &Transaction, all: &[Listed], gives: &[String], now: i64) -> Result<()> {
    for p in all {
        one(t, p, gives, now).with_context(|| format!("people: {}", p.name))?;
    }
    let mut q = t.prepare("SELECT id, name FROM people WHERE listed = ?1")?;
    let had = q.query_map([LISTED], |r| Ok((r.get(0)?, r.get(1)?)))?;
    for (id, name) in had.collect::<Result<Vec<(String, String)>, _>>()? {
        if all.iter().any(|p| p.name == name) {
            continue;
        }
        let q = "UPDATE people SET listed = CASE state WHEN 'active' THEN ?2 ELSE ?3 END,
                 state = CASE state WHEN 'active' THEN 'paused' ELSE state END WHERE id = ?1";
        t.execute(q, params![id, TAKEN_OUT, OUT_PAUSED])?;
        shut(t, &id, now)?;
        note(
            t,
            now,
            "",
            Kind::People,
            &format!("paused {id}: not in the configuration any more"),
            "",
        )?;
    }
    Ok(())
}

fn one(t: &Transaction, p: &Listed, gives: &[String], now: i64) -> Result<()> {
    let q = "SELECT id, state, listed, invite IS NOT NULL FROM people WHERE name = ?1";
    let found = t.query_row(q, [&p.name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)));
    let found: Option<(String, State, i64, bool)> = found.optional()?;
    let id = match found {
        // Whoever took the name with an invite must not get what is written for somebody else.
        Some((_, _, _, true)) => bail!("somebody joined under this name with an invite"),
        Some((_, State::Removed, ..)) => bail!("somebody of this name was removed"),
        Some((id, _, was, _)) => {
            if was != LISTED {
                let back =
                    "UPDATE people SET listed = ?2, state = CASE WHEN ?3 THEN 'active' ELSE state END WHERE id = ?1";
                t.execute(back, params![id, LISTED, was == TAKEN_OUT])?;
                note(t, now, "", Kind::People, &format!("{id} is in the configuration"), "")?;
            }
            id
        }
        None => {
            let id = store::new_id()?;
            let q = "INSERT INTO people (id, name, email, email_ok, password, password_at, state, listed, created)
                     VALUES (?1, ?2, ?3, ?3 IS NOT NULL AND NOT EXISTS (SELECT 1 FROM people WHERE email = ?3 AND email_ok = 1),
                       ?4, ?5, 'active', ?6, ?5)";
            t.execute(q, params![id, p.name, p.email, p.password_hash, now, LISTED])?;
            note(
                t,
                now,
                "",
                Kind::People,
                &format!("made {id} from the configuration"),
                "",
            )?;
            id
        }
    };
    t.execute("DELETE FROM groups WHERE person = ?1 AND listed", [&id])?;
    // Ticked in the pages, and no longer something to tick.
    let mut has = t.prepare("SELECT name FROM groups WHERE person = ?1")?;
    let has = has
        .query_map([&id], |r| r.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    for g in has.iter().filter(|g| !gives.contains(g)) {
        t.execute("DELETE FROM groups WHERE person = ?1 AND name = ?2", [&id, g])?;
    }
    for g in &p.groups {
        // Also ticked: the configuration counts, and asks what it asks.
        let q = "INSERT INTO groups (person, name, listed) VALUES (?1, ?2, 1)
                 ON CONFLICT (person, name) DO UPDATE SET listed = 1, one_ok = 0";
        t.execute(q, [&id, g])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use store::Store;

    fn ana(groups: &[&str]) -> Listed {
        Listed {
            name: "ana".into(),
            email: Some("ana@example.net".into()),
            groups: groups.iter().map(|g| (*g).into()).collect(),
            password_hash: None,
        }
    }

    #[tokio::test]
    async fn in_out_and_in_again() {
        let s = Store::memory().unwrap();
        let of = |t: &Transaction| {
            let p = crate::all(t).unwrap().remove(0);
            (p.id, p.state, p.groups, p.email_ok)
        };
        s.change(move |t| {
            follow(t, &[ana(&["admin"])], &[], 1)?;
            let (id, state, groups, ok) = of(t);
            assert!(state == State::Active && groups == ["admin"] && ok);
            // Their own email stays; the groups follow.
            t.execute("UPDATE people SET email = 'new@example.net'", [])?;
            follow(t, &[ana(&["user"])], &[], 2)?;
            assert_eq!(of(t), (id.clone(), State::Active, vec!["user".into()], true));
            assert_eq!(crate::all(t)?[0].email.as_deref(), Some("new@example.net"));
            // Paused by hand: a start does not undo it.
            t.execute("UPDATE people SET state = 'paused'", [])?;
            follow(t, &[ana(&["user"])], &[], 3)?;
            assert_eq!(of(t).1, State::Paused);
            t.execute("UPDATE people SET state = 'active'", [])?;
            follow(t, &[], &[], 4)?;
            assert_eq!(of(t).1, State::Paused);
            follow(t, &[ana(&["user"])], &[], 5)?;
            assert_eq!((of(t).0, of(t).1), (id.clone(), State::Active));
            // What the owner ticked stays, until it is no longer something to tick.
            t.execute("INSERT INTO groups (person, name) VALUES (?1, 'films')", [&id])?;
            follow(t, &[ana(&["user"])], &["films".into()], 6)?;
            assert_eq!(of(t).2, ["films", "user"]);
            follow(t, &[ana(&["user"])], &[], 7)?;
            assert_eq!(of(t).2, ["user"]);
            // In both places: the configuration counts, and only it takes the group away.
            t.execute(
                "INSERT INTO groups (person, name, one_ok) VALUES (?1, 'films', 1)",
                [&id],
            )?;
            let films = ["films".to_string()];
            follow(t, &[ana(&["films"])], &films, 8)?;
            let p = crate::all(t)?.remove(0);
            assert_eq!(
                (&p.groups[..], &p.listed[..], p.eased.len()),
                (&films[..], &films[..], 0)
            );
            follow(t, &[ana(&["user"])], &films, 9)?;
            assert_eq!(of(t).2, ["user"]);
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn not_for_a_guest_who_took_the_name() {
        let s = Store::memory().unwrap();
        let work = |t: &Transaction| {
            let q = "INSERT INTO people (id, name, state, invite, created) VALUES ('g', 'ana', 'active', 'i', 0)";
            t.execute(q, [])?;
            follow(t, &[ana(&["admin"])], &[], 1)
        };
        assert!(s.change(work).await.is_err());
    }

    #[test]
    fn mistakes() {
        assert!(check(&[ana(&["user"])]).is_ok());
        assert!(check(&[ana(&[]), ana(&[])]).is_err());
        assert!(check(&[ana(&[" "])]).is_err());
        let mut p = ana(&[]);
        p.password_hash = Some("secret".into());
        assert!(check(&[p]).is_err());
    }
}
