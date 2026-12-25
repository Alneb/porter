// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sessions. What counts is what was proved in this one (1). Only active people have any: every look
//! asks the person's state too, so pausing needs nobody to clean up first (15).
//!
//! A browser has two cookies and may hold several accounts, one session each, one of them in use.
//! The *main* cookie goes to porter's own address only and is what porter's pages act on. The *site*
//! cookie goes to every site here, so an app that got hold of it could open sites, but not change a
//! password, switch account or sign in to an app (30).

use anyhow::{Result, bail};
use store::{OptionalExtension, Secret, Transaction, params};

#[derive(Debug, Clone, Copy)]
pub enum Cookie<'a> {
    Main(&'a str),
    Site(&'a str),
}

/// New values for both, after every sign-in, proof or switch: the old ones stop working (3).
#[derive(Debug)]
pub struct Cookies {
    pub main: Secret,
    pub site: Secret,
    /// The browser may forget them then; none: when it is closed. Of its accounts, the one that lasts longest
    /// decides: they share these.
    pub until: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub person: String,
    pub name: String,
    pub groups: Vec<String>,
    /// Those for which one factor is enough, though the configuration says two.
    pub eased: Vec<String>,
    pub first_at: i64,
    /// A second factor was given in this session, then.
    pub second_at: Option<i64>,
    pub created: i64,
    pub seen: i64,
    pub until: i64,
    pub label: String,
}

impl Session {
    /// Proved again lately enough to change a password or key (4).
    pub fn fresh(&self, now: i64, within: i64) -> bool {
        fresh(self.first_at, self.second_at, now, within)
    }

    /// The last time they proved anything.
    pub fn proved_at(&self) -> i64 {
        self.second_at.map_or(self.first_at, |s| s.max(self.first_at))
    }
}

/// A clock that went back makes nothing fresh.
fn fresh(first: i64, second: Option<i64>, now: i64, within: i64) -> bool {
    let last = second.map_or(first, |s| s.max(first));
    now.checked_sub(last).is_some_and(|ago| ago >= 0 && ago <= within)
}

/// For every input: no overflow, and exactly what it says.
#[cfg(kani)]
#[kani::proof]
fn fresh_is_what_it_says() {
    let (first, second): (i64, Option<i64>) = (kani::any(), kani::any());
    let (now, within): (i64, i64) = (kani::any(), kani::any());
    let last = i128::from(first).max(second.map_or(i128::MIN, i128::from));
    let ago = i128::from(now) - last;
    let said = fresh(first, second, now, within);
    if ago <= i128::from(i64::MAX) {
        assert_eq!(said, ago >= 0 && ago <= i128::from(within));
    } else {
        assert!(!said);
    }
}

/// How long one lasts, and how long unused.
#[derive(Debug, Clone, Copy)]
pub struct Lasts {
    pub whole: i64,
    pub idle: i64,
    /// Not over when the browser is closed.
    pub kept: bool,
}

/// What makes a session work, wherever it is asked.
const WORKS: &str = "s.until > ?2 AND s.seen + s.idle > ?2
    AND p.state = 'active' AND (p.until IS NULL OR p.until > ?2)";

/// Somebody just gave a first proof, or with a key both (2). `main`: the browser's cookie, if any;
/// its other accounts stay, and one it already had for this person is replaced.
pub fn begin(
    t: &Transaction,
    main: Option<&str>,
    person: &str,
    both: bool,
    lasts: Lasts,
    label: &str,
    now: i64,
) -> Result<Cookies> {
    let old = main.map(|m| browser(t, m)).transpose()?.flatten();
    let mut cookies = Cookies {
        main: Secret::new()?,
        site: Secret::new()?,
        until: None,
    };
    let b = match old {
        Some(b) => b,
        None => {
            let id = store::new_id()?;
            t.execute(
                "INSERT INTO browsers (id, main, site, created) VALUES (?1, ?2, ?3, ?4)",
                params![id, cookies.main.hash(), cookies.site.hash(), now],
            )?;
            id
        }
    };
    t.execute("DELETE FROM sessions WHERE browser = ?1 AND person = ?2", [&b, person])?;
    let id = store::new_id()?;
    let made = t.execute(
        "INSERT INTO sessions (id, browser, person, first_at, second_at, created, seen, until, idle, kept, label)
         SELECT ?1, ?2, id, ?4, ?5, ?4, ?4, ?6, ?7, ?8, ?9 FROM people
         WHERE id = ?3 AND state = 'active' AND (until IS NULL OR until > ?4)",
        params![
            id,
            b,
            person,
            now,
            both.then_some(now),
            now + lasts.whole,
            lasts.idle,
            lasts.kept,
            label
        ],
    )?;
    if made != 1 {
        bail!("no session for somebody who is not active");
    }
    turn(t, &b, &id, &mut cookies, now)?;
    Ok(cookies)
}

fn browser(t: &Transaction, main: &str) -> Result<Option<String>> {
    let mut q = t.prepare_cached("SELECT id FROM browsers WHERE main = ?1")?;
    Ok(q.query_row([store::hash(main)], |r| r.get(0)).optional()?)
}

fn turn(t: &Transaction, browser: &str, session: &str, new: &mut Cookies, now: i64) -> Result<()> {
    t.execute(
        "UPDATE browsers SET main = ?2, site = ?3, current = ?4 WHERE id = ?1",
        params![browser, new.main.hash(), new.site.hash(), session],
    )?;
    let q = "SELECT max(until) FROM sessions WHERE browser = ?1 AND kept AND until > ?2 AND seen + idle > ?2";
    new.until = t.query_row(q, params![browser, now], |r| r.get(0))?;
    Ok(())
}

/// The account in use, if it still works.
pub fn find(t: &Transaction, cookie: Cookie, now: i64) -> Result<Option<Session>> {
    let (which, value) = match cookie {
        Cookie::Main(v) => ("main", v),
        Cookie::Site(v) => ("site", v),
    };
    let found = read(
        t,
        &format!("b.{which} = ?1 AND s.id = b.current"),
        store::hash(value),
        now,
    )?;
    let Some(s) = found.into_iter().next() else {
        return Ok(None);
    };
    // Once a minute is enough: a page asks for this many times.
    if now - s.seen >= 60 {
        t.execute("UPDATE sessions SET seen = ?2 WHERE id = ?1", params![s.id, now])?;
    }
    Ok(Some(s))
}

/// Every account of this browser that still works, the one used last first.
pub fn accounts(t: &Transaction, main: &str, now: i64) -> Result<Vec<Session>> {
    read(t, "b.main = ?1", store::hash(main), now)
}

/// Everywhere this person is signed in.
pub fn of(t: &Transaction, person: &str, now: i64) -> Result<Vec<Session>> {
    read(t, "s.person = ?1", person, now)
}

fn read(t: &Transaction, which: &str, value: impl store::sqlite::ToSql, now: i64) -> Result<Vec<Session>> {
    let mut q = t.prepare_cached(&format!(
        "SELECT s.id, p.id, p.name, s.first_at, s.second_at, s.created, s.seen, s.until, s.label
         FROM sessions s JOIN browsers b ON b.id = s.browser JOIN people p ON p.id = s.person
         WHERE {which} AND {WORKS} ORDER BY s.seen DESC, s.id"
    ))?;
    let found = q.query_map(params![value, now], |r| {
        Ok(Session {
            id: r.get(0)?,
            person: r.get(1)?,
            name: r.get(2)?,
            groups: Vec::new(),
            eased: Vec::new(),
            first_at: r.get(3)?,
            second_at: r.get(4)?,
            created: r.get(5)?,
            seen: r.get(6)?,
            until: r.get(7)?,
            label: r.get(8)?,
        })
    })?;
    let mut found = found.collect::<Result<Vec<_>, _>>()?;
    let mut q = t.prepare_cached("SELECT name, one_ok FROM groups WHERE person = ?1 ORDER BY name")?;
    for s in &mut found {
        for g in q.query_map([&s.person], |r| Ok((r.get(0)?, r.get(1)?)))? {
            let (name, one_ok): (String, bool) = g?;
            if one_ok {
                s.eased.push(name.clone());
            }
            s.groups.push(name);
        }
    }
    Ok(found)
}

/// The account in use gave a second factor.
pub fn raise(t: &Transaction, main: &str, now: i64) -> Result<Option<Cookies>> {
    match find(t, Cookie::Main(main), now)? {
        Some(s) => prove(t, main, &s.id, now),
        None => Ok(None),
    }
}

/// The account in use gave its first proof again.
pub fn again(t: &Transaction, main: &str, now: i64) -> Result<Option<Cookies>> {
    let Some(s) = find(t, Cookie::Main(main), now)? else {
        return Ok(None);
    };
    t.execute(
        "UPDATE sessions SET first_at = ?2, seen = ?2 WHERE id = ?1",
        params![s.id, now],
    )?;
    renew(t, main, &s.id, now)
}

/// Another account of the same browser. It keeps what was proved in it, no more. Whether it asks for
/// something first is the caller's to decide; `raised`: it asked for a key, which is a proof.
pub fn switch(t: &Transaction, main: &str, session: &str, raised: bool, now: i64) -> Result<Option<Cookies>> {
    if !accounts(t, main, now)?.iter().any(|s| s.id == session) {
        return Ok(None);
    }
    if raised {
        return prove(t, main, session, now);
    }
    t.execute("UPDATE sessions SET seen = ?2 WHERE id = ?1", params![session, now])?;
    renew(t, main, session, now)
}

/// Another account of this browser gave a second factor, for an app. The one in use stays in use.
pub fn raise_one(t: &Transaction, main: &str, session: &str, now: i64) -> Result<Option<Cookies>> {
    if !accounts(t, main, now)?.iter().any(|s| s.id == session) {
        return Ok(None);
    }
    let q = "SELECT current FROM browsers WHERE main = ?1";
    let current: Option<String> = t.query_row(q, [store::hash(main)], |r| r.get(0))?;
    t.execute(
        "UPDATE sessions SET second_at = ?2 WHERE id = ?1",
        params![session, now],
    )?;
    renew(t, main, current.as_deref().unwrap_or(session), now)
}

/// Which account this browser took last for an app; and remembering it.
pub fn last_for(t: &Transaction, main: &str, client: &str) -> Result<Option<String>> {
    let q = "SELECT l.person FROM app_last l JOIN browsers b ON b.id = l.browser WHERE b.main = ?1 AND l.client = ?2";
    Ok(t.query_row(q, params![store::hash(main), client], |r| r.get(0))
        .optional()?)
}

pub fn took_for(t: &Transaction, main: &str, client: &str, person: &str) -> Result<()> {
    t.execute(
        "INSERT INTO app_last (browser, client, person) SELECT id, ?2, ?3 FROM browsers WHERE main = ?1
         ON CONFLICT (browser, client) DO UPDATE SET person = ?3",
        params![store::hash(main), client, person],
    )?;
    Ok(())
}

fn prove(t: &Transaction, main: &str, session: &str, now: i64) -> Result<Option<Cookies>> {
    t.execute(
        "UPDATE sessions SET second_at = ?2, seen = ?2 WHERE id = ?1",
        params![session, now],
    )?;
    renew(t, main, session, now)
}

fn renew(t: &Transaction, main: &str, session: &str, now: i64) -> Result<Option<Cookies>> {
    let Some(b) = browser(t, main)? else {
        return Ok(None);
    };
    let mut new = Cookies {
        main: Secret::new()?,
        site: Secret::new()?,
        until: None,
    };
    turn(t, &b, session, &mut new, now)?;
    Ok(Some(new))
}

/// One session of this person, from their list of devices or accounts.
pub fn end(t: &Transaction, person: &str, session: &str) -> Result<bool> {
    let q = "DELETE FROM sessions WHERE id = ?1 AND person = ?2";
    Ok(t.execute(q, [session, person])? == 1)
}

/// "Sign out of all" in this browser.
pub fn end_browser(t: &Transaction, main: &str) -> Result<()> {
    t.execute("DELETE FROM browsers WHERE main = ?1", [store::hash(main)])?;
    Ok(())
}

/// Everywhere, apps included: a new password, a pause, "sign out everywhere". `but`: the session that asks.
/// Apps that can be told are told soon after.
pub fn end_all(t: &Transaction, person: &str, but: Option<&str>, now: i64) -> Result<usize> {
    let n = t.execute(
        "DELETE FROM sessions WHERE person = ?1 AND (?2 IS NULL OR id <> ?2)",
        params![person, but],
    )?;
    t.execute("DELETE FROM grants WHERE person = ?1", [person])?;
    t.execute("UPDATE people SET out_at = ?2 WHERE id = ?1", params![person, now])?;
    t.execute("INSERT OR REPLACE INTO goodbyes (person) VALUES (?1)", [person])?;
    Ok(n)
}

/// Now and then: what no longer works, and browsers left without any account.
pub fn forget_old(t: &Transaction, now: i64) -> Result<()> {
    t.execute("DELETE FROM sessions WHERE until <= ?1 OR seen + idle <= ?1", [now])?;
    t.execute(
        "DELETE FROM browsers WHERE id NOT IN (SELECT browser FROM sessions)",
        [],
    )?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use store::Store;

    pub async fn with_ana() -> (Store, String) {
        let s = Store::memory().unwrap();
        let id = store::new_id().unwrap();
        let ana = id.clone();
        s.change(move |t| {
            t.execute(
                "INSERT INTO people (id, name, state, created) VALUES (?1, 'ana', 'active', 0)",
                [&id],
            )?;
            t.execute("INSERT INTO groups (person, name) VALUES (?1, 'user')", [&id])?;
            Ok(())
        })
        .await
        .unwrap();
        (s, ana)
    }

    const DAY: Lasts = Lasts {
        whole: 86400,
        idle: 3600,
        kept: true,
    };

    fn main_of(t: &Transaction, c: &Cookies, now: i64) -> Option<Session> {
        find(t, Cookie::Main(c.main.expose()), now).unwrap()
    }

    fn site_of(t: &Transaction, c: &Cookies, now: i64) -> Option<Session> {
        find(t, Cookie::Site(c.site.expose()), now).unwrap()
    }

    #[tokio::test]
    async fn from_one_proof_to_two() {
        let (s, ana) = with_ana().await;
        s.change(move |t| {
            let one = begin(t, None, &ana, false, DAY, "", 100)?;
            let f = main_of(t, &one, 100).unwrap();
            assert_eq!((f.name.as_str(), f.second_at), ("ana", None));
            assert_eq!(f.groups, ["user"]);
            let two = raise(t, one.main.expose(), 200)?.unwrap();
            assert!(main_of(t, &one, 200).is_none(), "the old cookie is dead");
            assert!(site_of(t, &one, 200).is_none(), "both of them");
            let f = main_of(t, &two, 200).unwrap();
            assert_eq!((f.first_at, f.second_at), (100, Some(200)));
            assert_eq!(site_of(t, &two, 200).unwrap(), f);
            assert!(f.fresh(500, 300) && !f.fresh(501, 300) && !f.fresh(150, 300));
            assert!(raise(t, "made up", 200)?.is_none());
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn the_site_cookie_only_opens_sites() {
        let (s, ana) = with_ana().await;
        s.change(move |t| {
            let c = begin(t, None, &ana, true, DAY, "", 0)?;
            let site = c.site.expose();
            assert!(find(t, Cookie::Main(site), 0)?.is_none());
            assert!(raise(t, site, 0)?.is_none() && accounts(t, site, 0)?.is_empty());
            let id = main_of(t, &c, 0).unwrap().id;
            assert!(switch(t, site, &id, false, 0)?.is_none());
            end_browser(t, site)?;
            let more = begin(t, Some(site), &ana, false, DAY, "", 0)?;
            assert_eq!(accounts(t, more.main.expose(), 0)?.len(), 1, "a browser of its own");
            assert!(main_of(t, &c, 0).is_some());
            assert!(find(t, Cookie::Site(c.main.expose()), 0)?.is_none());
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn several_accounts() {
        let (s, ana) = with_ana().await;
        s.change(move |t| {
            t.execute(
                "INSERT INTO people (id, name, state, created) VALUES ('b', 'bob', 'active', 0)",
                [],
            )?;
            let one = begin(t, None, &ana, true, DAY, "", 0)?;
            let two = begin(t, Some(one.main.expose()), "b", false, DAY, "", 10)?;
            assert!(main_of(t, &one, 10).is_none());
            let all = accounts(t, two.main.expose(), 10)?;
            assert_eq!(all.iter().map(|s| &s.name[..]).collect::<Vec<_>>(), ["bob", "ana"]);
            assert_eq!(
                main_of(t, &two, 10).unwrap().second_at,
                None,
                "ana's proof is not bob's"
            );
            let back = switch(t, two.main.expose(), &all[1].id, false, 20)?.unwrap();
            let f = main_of(t, &back, 20).unwrap();
            assert_eq!((&f.name[..], f.second_at, f.until), ("ana", Some(0), 86400));

            // Somebody else's session does not become this browser's.
            let other = begin(t, None, "b", true, DAY, "", 20)?;
            let theirs = main_of(t, &other, 20).unwrap().id;
            assert!(switch(t, back.main.expose(), &theirs, true, 20)?.is_none());
            assert!(!end(t, &ana, &theirs)?);

            // The same account again replaces, never adds.
            let again = begin(t, Some(back.main.expose()), &ana, false, DAY, "", 30)?;
            assert_eq!(accounts(t, again.main.expose(), 30)?.len(), 2);
            assert_eq!(main_of(t, &again, 30).unwrap().second_at, None);
            end_browser(t, again.main.expose())?;
            assert!(site_of(t, &again, 30).is_none() && of(t, &ana, 30)?.is_empty());
            assert_eq!(of(t, "b", 30)?.len(), 1);
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn they_end() {
        let (s, ana) = with_ana().await;
        s.change(move |t| {
            let c = begin(t, None, &ana, true, DAY, "", 0)?;
            assert!(main_of(t, &c, 3599).is_some(), "used in time");
            assert!(main_of(t, &c, 3599 + 3600).is_none(), "unused too long");
            let mut now = 3599;
            while now < 86400 {
                assert!(site_of(t, &c, now).is_some());
                now += 3000;
            }
            assert!(main_of(t, &c, 86400).is_none(), "using it does not move its end");

            let a = begin(t, None, &ana, false, DAY, "", 0)?;
            let b = begin(t, None, &ana, false, DAY, "", 0)?;
            let id = main_of(t, &a, 0).unwrap().id;
            assert_eq!(end_all(t, &ana, Some(&id), 0)?, 2);
            assert!(main_of(t, &a, 1).is_some() && main_of(t, &b, 1).is_none());
            forget_old(t, 1)?;
            let left: i64 = t.query_row("SELECT count(*) FROM browsers", [], |r| r.get(0))?;
            assert_eq!(left, 1);
            assert!(end(t, &ana, &id)? && main_of(t, &a, 1).is_none());
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn only_the_active_have_one() {
        let (s, ana) = with_ana().await;
        s.change(move |t| {
            let c = begin(t, None, &ana, true, DAY, "", 0)?;
            for state in ["paused", "waiting", "removed"] {
                t.execute("UPDATE people SET state = ?1", [state])?;
                assert!(main_of(t, &c, 1).is_none() && site_of(t, &c, 1).is_none(), "{state}");
                assert!(begin(t, None, &ana, true, DAY, "", 1).is_err(), "{state}");
                assert!(raise(t, c.main.expose(), 1)?.is_none(), "{state}");
                assert!(accounts(t, c.main.expose(), 1)?.is_empty(), "{state}");
            }
            t.execute("UPDATE people SET state = 'active', until = 50", [])?;
            assert!(main_of(t, &c, 49).is_some() && main_of(t, &c, 50).is_none());
            Ok(())
        })
        .await
        .unwrap();
    }
}
