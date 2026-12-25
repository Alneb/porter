// SPDX-License-Identifier: AGPL-3.0-or-later
//! Groups and what they include. Kept for a person is only what somebody gave them. What they are in, what an app is
//! told and where a password is enough all follow from that, and are worked out here and nowhere else.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use rusqlite::{Transaction, params};

/// Which group includes which, all the way down, and the app each belongs to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Includes {
    has: BTreeMap<String, BTreeSet<String>>,
    /// Those the pages give, and their app if it is said.
    gives: BTreeMap<String, Option<String>>,
}

/// At every start, once the configuration's people have their groups: these may include more than before.
pub fn hold(t: &Transaction) -> Result<()> {
    t.execute(
        "INSERT OR IGNORE INTO held (person, name) SELECT g.person, i.has FROM groups g JOIN includes i ON i.name = g.name
         WHERE g.listed OR g.name IN (SELECT name FROM gives)",
        [],
    )?;
    Ok(())
}

/// All that somebody was ever in.
pub fn held(t: &Transaction, person: &str) -> Result<BTreeSet<String>> {
    let mut q = t.prepare_cached("SELECT name FROM held WHERE person = ?1")?;
    let all = q.query_map([person], |r| r.get(0))?;
    Ok(all.collect::<Result<_, _>>()?)
}

impl Includes {
    /// `direct`: as it is written. An error if a group would include itself.
    pub fn new(direct: &BTreeMap<String, Vec<String>>, gives: BTreeMap<String, Option<String>>) -> Result<Self> {
        let mut has = BTreeMap::new();
        for name in direct.keys() {
            let mut found = BTreeSet::new();
            let mut next: Vec<&String> = direct[name].iter().collect();
            while let Some(g) = next.pop() {
                if g == name {
                    bail!("includes: the group {name:?} includes itself, perhaps through others");
                }
                if g.trim().is_empty() || g.contains('\n') {
                    bail!("includes: {g:?} in {name:?} is no name for a group");
                }
                if found.insert(g.clone()) {
                    next.extend(direct.get(g).into_iter().flatten());
                }
            }
            has.insert(name.clone(), found);
        }
        Ok(Includes { has, gives })
    }

    pub fn of(&self, group: &str) -> impl Iterator<Item = &String> {
        self.has.get(group).into_iter().flatten()
    }

    pub fn includes(&self, group: &str, other: &str) -> bool {
        self.has.get(group).is_some_and(|h| h.contains(other))
    }

    /// These and all that they include.
    pub fn with<'a>(&self, groups: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
        let all = groups.into_iter().flat_map(|g| {
            let more = self.of(g).cloned();
            std::iter::once(g.to_string()).chain(more)
        });
        all.collect()
    }

    fn same_app(&self, a: &str, b: &str) -> bool {
        let app = |g: &str| self.gives.get(g).cloned().flatten();
        app(a).is_some_and(|x| app(b) == Some(x))
    }

    /// Without those that another one of the same app includes: an app hears of the highest only.
    pub fn highest(&self, all: &BTreeSet<String>) -> Vec<String> {
        let covered = |g: &String| all.iter().any(|h| self.includes(h, g) && self.same_app(h, g));
        all.iter().filter(|g| !covered(g)).cloned().collect()
    }

    /// Without those that another one includes, of whatever app: what was given, and nothing counted twice.
    pub fn outermost(&self, all: &BTreeSet<String>) -> BTreeSet<String> {
        let covered = |g: &String| all.iter().any(|h| self.includes(h, g));
        all.iter().filter(|g| !covered(g)).cloned().collect()
    }

    /// At every start, as the configuration says it.
    pub fn save(&self, t: &Transaction) -> Result<()> {
        t.execute_batch("DELETE FROM includes; DELETE FROM gives")?;
        for (name, all) in &self.has {
            for g in all {
                t.execute("INSERT INTO includes (name, has) VALUES (?1, ?2)", [name, g])?;
            }
        }
        for (name, app) in &self.gives {
            t.execute("INSERT INTO gives (name, app) VALUES (?1, ?2)", params![name, app])?;
        }
        Ok(())
    }

    fn read(t: &Transaction) -> Result<Self> {
        let mut all = Includes::default();
        let mut q = t.prepare_cached("SELECT name, has FROM includes")?;
        for row in q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))? {
            let (name, g): (String, String) = row?;
            all.has.entry(name).or_default().insert(g);
        }
        let mut q = t.prepare_cached("SELECT name, app FROM gives")?;
        for row in q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))? {
            let (name, app) = row?;
            all.gives.insert(name, app);
        }
        Ok(all)
    }
}

/// One that somebody gave them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    pub name: String,
    /// In the configuration, which alone takes it away.
    pub listed: bool,
    /// The owner says that a password is enough for it.
    pub eased: bool,
}

/// Somebody's groups. There is no plain list of them, so that nobody takes the wrong one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Groups {
    given: Vec<Given>,
    open: Vec<String>,
    told: Vec<String>,
    first: Vec<String>,
    strict: Vec<String>,
    eased: Vec<String>,
}

impl Groups {
    pub fn new(given: Vec<Given>, all: &Includes) -> Self {
        let names = |eased: bool| given.iter().filter(move |g| g.eased == eased).map(|g| &g.name[..]);
        let strict = all.with(names(false));
        let open = all.with(given.iter().map(|g| &g.name[..]));
        Groups {
            told: all.highest(&open),
            first: names(false).map(String::from).collect(),
            eased: names(true).filter(|g| !strict.contains(*g)).map(String::from).collect(),
            strict: strict.into_iter().collect(),
            open: open.into_iter().collect(),
            given,
        }
    }

    pub fn read(t: &Transaction, person: &str) -> Result<Self> {
        let all = Includes::read(t).context("the groups")?;
        // Ticked once, and not in the pages any more: it opens nothing, and is kept in case it comes back.
        let mut q = t.prepare_cached(
            "SELECT name, listed, one_ok FROM groups
             WHERE person = ?1 AND (listed OR name IN (SELECT name FROM gives)) ORDER BY name",
        )?;
        let given = q.query_map([person], |r| {
            Ok(Given {
                name: r.get(0)?,
                listed: r.get(1)?,
                eased: r.get(2)?,
            })
        })?;
        Ok(Groups::new(given.collect::<Result<_, _>>()?, &all))
    }

    /// Every group they are in, also through another: this is what rules, apps and helpers go by to let them in.
    pub fn that_open(&self) -> &[String] {
        &self.open
    }

    /// What apps hear, in claims and headers: the same without what another one of the same app covers.
    pub fn told_to_apps(&self) -> &[String] {
        &self.told
    }

    /// Only what somebody gave them: to show it and to change it.
    pub fn given(&self) -> &[Given] {
        &self.given
    }

    pub fn is_given(&self, group: &str) -> bool {
        self.given.iter().any(|g| g.name == group)
    }

    pub fn is_listed(&self, group: &str) -> bool {
        self.given.iter().any(|g| g.name == group && g.listed)
    }

    /// Where a password is enough. Never one that they have in another way too, nor what an eased one includes.
    pub fn eased(&self) -> &[String] {
        &self.eased
    }

    /// What asks for all that the configuration says: everything but the eased ones and what they include.
    pub fn strict(&self) -> &[String] {
        &self.strict
    }

    /// One who manages the others: only the configuration makes them so, and by this very group.
    pub fn owns(&self, owner_group: &str) -> bool {
        self.is_listed(owner_group)
    }

    /// Does an app with this list let them in, and with both factors? What they were given decides before what
    /// comes with it, and an eased group only where no other opens it.
    pub fn may(&self, opens: &[(&str, bool)]) -> Option<bool> {
        let first = |some: &[String]| opens.iter().find(|(g, _)| some.iter().any(|s| s == g)).map(|o| o.1);
        first(&self.first)
            .or_else(|| first(&self.strict))
            .or_else(|| first(&self.eased).map(|_| false))
            .or_else(|| first(&self.open))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Includes {
        let has = [
            ("user", &["guest", "films"][..]),
            ("library", &["guest"]),
            ("boss", &["library"]),
            ("friends", &["user"]),
        ];
        let has = has.map(|(n, l)| (n.to_string(), l.iter().map(|g| (*g).to_string()).collect()));
        let gives = [
            ("guest", Some("Music")),
            ("library", Some("Music")),
            ("boss", Some("Music")),
            ("films", Some("Films")),
            ("series", Some("Films")),
        ];
        let gives = gives.map(|(g, a)| (g.to_string(), a.map(String::from)));
        Includes::new(&has.into(), gives.into()).unwrap()
    }

    fn groups(given: &[&str]) -> Groups {
        let one = |g: &&str| Given {
            name: g.trim_end_matches('*').into(),
            listed: false,
            eased: g.ends_with('*'),
        };
        Groups::new(given.iter().map(one).collect(), &all())
    }

    #[test]
    fn what_is_included_opens_too() {
        let g = groups(&["friends"]);
        assert_eq!(g.that_open(), ["films", "friends", "guest", "user"], "two levels down");
        assert!(g.is_given("friends") && !g.is_given("user"));
    }

    #[test]
    fn apps_hear_the_highest_of_their_own() {
        for (given, told) in [
            (&["user", "library"][..], &["films", "library", "user"][..]),
            (&["user", "boss"], &["boss", "films", "user"]),
            (&["user"], &["films", "guest", "user"]),
            (&["films", "series"], &["films", "series"]),
            // The groups above have no app of their own.
            (&["friends"], &["films", "friends", "guest", "user"]),
        ] {
            assert_eq!(groups(given).told_to_apps(), told);
        }
    }

    #[test]
    fn a_password_is_enough_only_where_it_was_said() {
        let may = |given: &[&str], opens: &[(&str, bool)]| groups(given).may(opens);
        let music = [("guest", true), ("library", true), ("boss", true)];
        assert_eq!(may(&["library*"], &music), Some(false));
        assert_eq!(may(&["library*", "user"], &music), Some(true), "guest through user");
        assert_eq!(may(&["library*"], &[("guest", true)]), Some(true), "it does not travel");
        assert_eq!(
            may(&["library*", "boss"], &music),
            Some(true),
            "included in one without"
        );
        assert_eq!(may(&["films"], &music), None);
        // What was given goes before what comes with it, so including something makes nothing easier.
        assert_eq!(may(&["boss"], &[("guest", false), ("boss", true)]), Some(true));
        assert_eq!(may(&["boss"], &[("guest", false)]), Some(false));
    }

    #[test]
    fn no_loops() {
        let loops = |all: &[(&str, &[&str])]| {
            let all = all.iter().map(|(n, l)| {
                let l = l.iter().map(|g| (*g).to_string()).collect();
                ((*n).to_string(), l)
            });
            Includes::new(&all.collect(), BTreeMap::new()).is_err()
        };
        assert!(loops(&[("a", &["a"])]));
        assert!(loops(&[("a", &["b"]), ("b", &["c"]), ("c", &["a"])]));
        assert!(loops(&[("x", &["a"]), ("a", &["b"]), ("b", &["a"])]));
        assert!(!loops(&[("a", &["b", "c"]), ("b", &["d"]), ("c", &["d"])]), "met twice");
    }

    #[tokio::test]
    async fn one_that_is_not_given_any_more_opens_nothing() {
        let s = crate::Store::memory().unwrap();
        s.change(|t| {
            t.execute_batch(
                "INSERT INTO people (id, name, state, created) VALUES ('a', 'ana', 'active', 0);
                 INSERT INTO groups (person, name, listed) VALUES ('a', 'library', 0), ('a', 'old', 0), ('a', 'own', 1)",
            )?;
            all().save(t)?;
            let of = |t: &Transaction| Ok::<_, anyhow::Error>(Groups::read(t, "a")?.that_open().to_vec());
            assert_eq!(of(t)?, ["guest", "library", "own"]);
            assert_eq!(Includes::read(t)?, all());
            Includes::default().save(t)?;
            assert_eq!(of(t)?, ["own"]);
            all().save(t)?;
            assert_eq!(of(t)?, ["guest", "library", "own"], "it came back");
            Ok(())
        })
        .await
        .unwrap();
    }
}
