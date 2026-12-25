// SPDX-License-Identifier: AGPL-3.0-or-later
//! People written in the configuration. Their groups follow it at every start, except those the owner gives in the pages. Email and password
//! there are the first ones only: afterwards people change their own.

use anyhow::{Context, Result, bail};
use store::{Kind, OptionalExtension, Transaction, note, params, ring};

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

/// At start: makes who is missing, sets the groups, and pauses who was listed and is not any more. What the owner
/// ticked in the pages stays as it is.
pub fn follow(t: &Transaction, all: &[Listed], now: i64) -> Result<()> {
    for p in all {
        one(t, p, now).with_context(|| format!("people: {}", p.name))?;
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
    // What the configuration gave goes with it: the owner may let them in again, but not with groups that nobody gives
    // them any more.
    let q = "DELETE FROM groups WHERE listed AND person IN (SELECT id FROM people WHERE listed IN (?1, ?2))";
    t.execute(q, [TAKEN_OUT, OUT_PAUSED])?;
    Ok(())
}

/// Nothing is made or changed for this one. The owner is told once, the program's output at every start.
fn left_out(t: &Transaction, p: &Listed, id: &str, why: &str, now: i64) -> Result<()> {
    let what = format!("left out of the configuration's people: {why}");
    tracing::error!("people: {}, {what}", p.name);
    let q = "SELECT count(*) FROM log WHERE who = ?1 AND what = ?2";
    let told: i64 = t.query_row(q, [id, &what], |r| r.get(0))?;
    if told > 0 {
        return Ok(());
    }
    ring(t, now, id, Kind::People, &what, "")
}

fn one(t: &Transaction, p: &Listed, now: i64) -> Result<()> {
    let q = "SELECT id, state, listed, invite IS NOT NULL FROM people WHERE name = ?1";
    let found = t.query_row(q, [&p.name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)));
    let found: Option<(String, State, i64, bool)> = found.optional()?;
    let id = match found {
        // Whoever took the name with an invite must not get what is written for somebody else. Everybody else can
        // still sign in: an invite must not keep the program from starting.
        Some((id, _, _, true)) => return left_out(t, p, &id, "somebody joined under this name with an invite", now),
        Some((id, State::Removed, ..)) => return left_out(t, p, &id, "somebody of this name was removed", now),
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
    // Those that stay keep what the owner said of the password.
    let mut q = t.prepare("SELECT name FROM groups WHERE person = ?1 AND listed")?;
    let had = q.query_map([&id], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
    for g in had.iter().filter(|g| !p.groups.contains(g)) {
        t.execute("DELETE FROM groups WHERE person = ?1 AND name = ?2", [&id, g])?;
    }
    for g in &p.groups {
        // Ticked until now: from here on the configuration counts, and asks what it asks.
        let q = "INSERT INTO groups (person, name, listed) VALUES (?1, ?2, 1)
                 ON CONFLICT (person, name) DO UPDATE SET one_ok = one_ok AND listed, listed = 1";
        t.execute(q, [&id, g])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use store::Store;
    use store::groups::Includes;

    use super::*;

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
            (p.id, p.state, p.groups.that_open().to_vec(), p.email_ok)
        };
        s.change(move |t| {
            follow(t, &[ana(&["admin"])], 1)?;
            let (id, state, groups, ok) = of(t);
            assert!(state == State::Active && groups == ["admin"] && ok);
            // Their own email stays; the groups follow.
            t.execute("UPDATE people SET email = 'new@example.net'", [])?;
            follow(t, &[ana(&["user"])], 2)?;
            assert_eq!(of(t), (id.clone(), State::Active, vec!["user".into()], true));
            assert_eq!(crate::all(t)?[0].email.as_deref(), Some("new@example.net"));
            // Paused by hand: a start does not undo it.
            t.execute("UPDATE people SET state = 'paused'", [])?;
            follow(t, &[ana(&["user"])], 3)?;
            assert_eq!(of(t).1, State::Paused);
            t.execute("UPDATE people SET state = 'active'", [])?;
            follow(t, &[], 4)?;
            assert_eq!(of(t).1, State::Paused);
            follow(t, &[ana(&["user"])], 5)?;
            assert_eq!((of(t).0, of(t).1), (id.clone(), State::Active));
            // What the owner ticked stays; while it is nothing to tick any more, it opens nothing.
            let pages = |all: &[&str]| {
                let all = all.iter().map(|g| ((*g).to_string(), None)).collect();
                Includes::new(&BTreeMap::new(), all).unwrap().save(t).unwrap();
            };
            pages(&["films"]);
            t.execute("INSERT INTO groups (person, name) VALUES (?1, 'films')", [&id])?;
            follow(t, &[ana(&["user"])], 6)?;
            assert_eq!(of(t).2, ["films", "user"]);
            pages(&[]);
            follow(t, &[ana(&["user"])], 7)?;
            assert_eq!(of(t).2, ["user"]);
            pages(&["films"]);
            assert_eq!(of(t).2, ["films", "user"], "it came back");
            // In both places: the configuration counts, and only it takes the group away.
            t.execute("UPDATE groups SET one_ok = 1 WHERE name = 'films'", [])?;
            follow(t, &[ana(&["films"])], 8)?;
            let p = crate::all(t)?.remove(0);
            assert!(p.groups.is_listed("films") && p.groups.eased().is_empty());
            // What the owner says of it there stays with it.
            t.execute("UPDATE groups SET one_ok = 1 WHERE name = 'films'", [])?;
            follow(t, &[ana(&["films", "user"])], 9)?;
            assert_eq!(crate::all(t)?.remove(0).groups.eased(), ["films"]);
            follow(t, &[ana(&["user"])], 9)?;
            assert_eq!(of(t).2, ["user"]);
            // Out of the configuration, and let in again by the owner: only with what the owner ticked.
            t.execute("INSERT INTO groups (person, name) VALUES (?1, 'films')", [&id])?;
            follow(t, &[], 10)?;
            let owner = crate::By { id: "o", place: "" };
            crate::resume(t, owner, &id, 11)?;
            assert_eq!(of(t).2, ["films"]);
            follow(t, &[], 12)?;
            assert_eq!(of(t).2, ["films"]);
            follow(t, &[ana(&["user"])], 13)?;
            assert_eq!(of(t).2, ["films", "user"], "back in the configuration");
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
            let mut bob = ana(&["user"]);
            (bob.name, bob.email) = ("bob".into(), None);
            for now in 1..4 {
                follow(t, &[ana(&["admin"]), bob.clone()], now)?;
            }
            let all = crate::all(t)?;
            let of = |n: &str| all.iter().find(|p| p.name == n).unwrap().groups.that_open().to_vec();
            assert!(of("ana").is_empty());
            assert_eq!(of("bob"), ["user"], "the others are followed all the same");
            let rung: i64 = t.query_row("SELECT count(*) FROM log WHERE ring AND who = 'g'", [], |r| r.get(0))?;
            assert_eq!(rung, 1);
            // Removed, and still in the configuration: as before.
            t.execute("UPDATE people SET state = 'removed', invite = NULL", [])?;
            follow(t, &[ana(&["admin"])], 5)?;
            assert!(
                crate::all(t)?
                    .iter()
                    .all(|p| p.name != "ana" || p.groups.given().is_empty())
            );
            Ok(())
        };
        s.change(work).await.unwrap();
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
