// SPDX-License-Identifier: AGPL-3.0-or-later
//! Every order of what can happen, up to a depth, on the real code and a real database.
//!
//! Beside the database goes a small model that says what should be true. After every single step all
//! cookies and links ever given out are tried, the dead ones too, and must do what the model says.
//! States the model has seen before at the same or a greater remaining depth are not walked again.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;

use people::By;
use signin::link::{self, Purpose};
use signin::session::{self, Cookie, Cookies, Lasts};
use store::{Store, Transaction};

const WHO: [&str; 2] = ["ana", "bob"];
const OWNER: By = By { id: "owner", place: "" };
/// Used at least every 2 ticks, 4 in all. A tick is a minute: use is written once a minute.
const TICK: i64 = 60;
const LASTS: Lasts = Lasts {
    whole: 4 * TICK,
    idle: 2 * TICK,
    kept: true,
};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
enum State {
    Active,
    Paused,
    Removed,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
struct Has {
    browser: usize,
    person: usize,
    current: bool,
    second: bool,
    ends: i64,
    unused_ends: i64,
}

#[derive(Clone, Default)]
struct Model {
    now: i64,
    people: [Option<State>; 2],
    /// Two browsers: the cookies each has now.
    browsers: [Option<[String; 2]>; 2],
    /// Sessions that should work, by id.
    sessions: Vec<(String, Has)>,
    links: Vec<(String, usize, i64)>,
    /// Cookies that were replaced, and sessions that ended.
    dead: Vec<[String; 2]>,
    ended: Vec<String>,
    dead_links: Vec<String>,
}

#[derive(Clone, Copy, Debug)]
enum Do {
    Begin(usize, usize, bool),
    Raise(usize),
    Use(usize),
    Switch(usize),
    End(usize),
    NewPassword(usize),
    SignOutOfAll(usize),
    Pause(usize),
    Resume(usize),
    Remove(usize),
    Link(usize),
    Reset(usize),
    Tick,
}

fn main_cookie(c: &[String; 2]) -> Cookie<'_> {
    Cookie::Main(&c[0])
}

impl Model {
    fn active(&self, p: usize) -> bool {
        self.people[p] == Some(State::Active)
    }

    fn end(&mut self, gone: impl Fn(&str, &Has) -> bool) {
        let (dead, live): (Vec<_>, Vec<_>) = std::mem::take(&mut self.sessions)
            .into_iter()
            .partition(|(s, c)| gone(s, c));
        self.sessions = live;
        self.ended.extend(dead.into_iter().map(|d| d.0));
    }

    fn end_links(&mut self, gone: impl Fn(usize, i64) -> bool) {
        let (dead, live): (Vec<_>, Vec<_>) = std::mem::take(&mut self.links)
            .into_iter()
            .partition(|l| gone(l.1, l.2));
        self.links = live;
        self.dead_links.extend(dead.into_iter().map(|d| d.0));
    }

    /// New cookies: the old pair must be dead from now on, and `person` is the one in use.
    fn turn(&mut self, b: usize, c: &Cookies, person: usize) {
        let new = [c.main.expose().to_string(), c.site.expose().to_string()];
        self.dead.extend(self.browsers[b].replace(new));
        for (_, h) in self.sessions.iter_mut().filter(|(_, h)| h.browser == b) {
            h.current = h.person == person;
        }
    }

    fn cookie(&self, b: usize) -> Option<String> {
        self.browsers[b].as_ref().map(|c| c[0].clone())
    }

    /// What matters for the future: no secrets, no dead ones, times relative to now.
    fn key(&self) -> String {
        let mut c: Vec<_> = self.sessions.iter().map(|(_, c)| c.clone()).collect();
        c.iter_mut().for_each(|c| {
            c.ends -= self.now;
            c.unused_ends -= self.now;
        });
        c.sort();
        let mut l: Vec<_> = self.links.iter().map(|l| (l.1, l.2 - self.now)).collect();
        l.sort_unstable();
        let b = self.browsers.each_ref().map(Option::is_some);
        format!("{:?}{b:?}{c:?}{l:?}", self.people)
    }

    fn can(&self) -> Vec<Do> {
        let mut all = vec![Do::Tick];
        for p in 0..WHO.len() {
            all.extend([Do::Pause(p), Do::Resume(p), Do::Remove(p), Do::Link(p)]);
            for b in 0..2 {
                all.extend([Do::Begin(b, p, false), Do::Begin(b, p, true)]);
            }
        }
        for (i, (_, h)) in self.sessions.iter().enumerate() {
            all.push(Do::End(i));
            if h.current {
                all.extend([Do::Raise(i), Do::Use(i), Do::NewPassword(i)]);
            } else {
                all.push(Do::Switch(i));
            }
        }
        all.extend((0..2).filter(|b| self.browsers[*b].is_some()).map(Do::SignOutOfAll));
        all.extend((0..self.links.len()).map(Do::Reset));
        all
    }
}

/// Does it to both, and checks that they agree on whether it is allowed.
fn step(t: &Transaction, m: &mut Model, what: Do) {
    let now = m.now;
    match what {
        Do::Tick => m.now += TICK,
        Do::Begin(b, p, both) => {
            t.execute_batch("SAVEPOINT form").unwrap();
            let old = m.cookie(b);
            let made = session::begin(t, old.as_deref(), WHO[p], both, LASTS, "", now);
            assert_eq!(made.is_ok(), m.active(p));
            if let Ok(c) = made {
                let id = session::find(t, Cookie::Main(c.main.expose()), now);
                let id = id.unwrap().unwrap().id;
                m.end(|_, h| h.browser == b && h.person == p);
                let has = Has {
                    browser: b,
                    person: p,
                    current: true,
                    second: both,
                    ends: now + LASTS.whole,
                    unused_ends: now + LASTS.idle,
                };
                m.sessions.push((id, has));
                m.turn(b, &c, p);
            } else {
                t.execute_batch("ROLLBACK TO form").unwrap();
            }
            t.execute_batch("RELEASE form").unwrap();
        }
        Do::Raise(i) | Do::Switch(i) => {
            let (id, h) = m.sessions[i].clone();
            let cookie = m.cookie(h.browser).unwrap();
            let c = match what {
                Do::Raise(_) => session::raise(t, &cookie, now),
                _ => session::switch(t, &cookie, &id, false, now),
            };
            m.turn(h.browser, &c.unwrap().unwrap(), h.person);
            m.sessions[i].1.second |= matches!(what, Do::Raise(_));
            m.sessions[i].1.unused_ends = now + LASTS.idle;
        }
        Do::Use(i) => {
            let c = m.browsers[m.sessions[i].1.browser].clone().unwrap();
            assert!(session::find(t, main_cookie(&c), now).unwrap().is_some());
            m.sessions[i].1.unused_ends = now + LASTS.idle;
        }
        Do::End(i) => {
            let (id, h) = m.sessions[i].clone();
            assert!(!session::end(t, WHO[1 - h.person], &id).unwrap(), "not theirs");
            assert!(session::end(t, WHO[h.person], &id).unwrap());
            m.end(|x, _| x == id);
        }
        Do::NewPassword(i) => {
            let (id, h) = m.sessions[i].clone();
            let by = By {
                id: WHO[h.person],
                place: "",
            };
            people::set_password(t, by, "hash", &id, now).unwrap();
            m.end(|x, c| c.person == h.person && x != id);
            m.end_links(|x, _| x == h.person);
        }
        Do::SignOutOfAll(b) => {
            session::end_browser(t, &m.cookie(b).unwrap()).unwrap();
            m.end(|_, h| h.browser == b);
            m.dead.extend(m.browsers[b].take());
        }
        Do::Pause(p) => {
            assert_eq!(people::pause(t, OWNER, WHO[p], now).is_ok(), m.active(p));
            if m.active(p) {
                m.people[p] = Some(State::Paused);
                m.end(|_, c| c.person == p);
                m.end_links(|x, _| x == p);
            }
        }
        Do::Resume(p) => {
            let paused = m.people[p] == Some(State::Paused);
            assert_eq!(people::resume(t, OWNER, WHO[p], now).is_ok(), paused);
            if paused {
                m.people[p] = Some(State::Active);
            }
        }
        Do::Remove(p) => {
            let there = m.people[p] != Some(State::Removed);
            assert_eq!(
                people::remove(t, OWNER, WHO[p], people::gone::How::Archive, now).is_ok(),
                there
            );
            m.people[p] = Some(State::Removed);
            m.end(|_, c| c.person == p);
            if there {
                m.end_links(|x, _| x == p);
            }
        }
        Do::Link(p) => {
            // The owner can press the button for anybody; it is worth nothing unless active.
            let s = link::make(t, Purpose::NewPassword, WHO[p], "", now + 2 * TICK).unwrap();
            m.end_links(|x, _| x == p);
            m.links.push((s.expose().into(), p, now + 2 * TICK));
        }
        Do::Reset(l) => {
            let (s, p, _) = m.links[l].clone();
            t.execute_batch("SAVEPOINT form").unwrap();
            let done = people::reset(t, &s, "hash", "", now);
            assert_eq!(done.is_ok(), m.active(p));
            if done.is_ok() {
                m.end(|_, c| c.person == p);
                m.end_links(|x, _| x == p);
            } else {
                // As `Store::change` does.
                t.execute_batch("ROLLBACK TO form").unwrap();
            }
            t.execute_batch("RELEASE form").unwrap();
        }
    }
    let now = m.now;
    m.end(|_, c| c.ends <= now || c.unused_ends <= now);
    m.end_links(|_, until| until <= now);
}

/// Every cookie, session and link there ever was. Looking may write, so it is undone.
fn check(t: &Transaction, m: &Model) {
    t.execute_batch("SAVEPOINT look").unwrap();
    for (b, cookies) in m.browsers.iter().enumerate() {
        let Some(c) = cookies else { continue };
        let mine = || m.sessions.iter().filter(move |(_, h)| h.browser == b);
        let mut works = session::accounts(t, &c[0], m.now).unwrap();
        works.sort_by(|x, y| x.id.cmp(&y.id));
        let mut should: Vec<_> = mine().collect();
        should.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(works.len(), should.len());
        for (w, (id, h)) in works.iter().zip(should) {
            assert_eq!((&w.id, &w.person[..]), (id, WHO[h.person]));
            assert_eq!(w.second_at.is_some(), h.second, "proved in this session only");
            assert!(m.active(h.person));
        }
        let current = mine().find(|(_, h)| h.current).map(|(id, _)| id.clone());
        for cookie in [main_cookie(c), Cookie::Site(&c[1])] {
            let f = session::find(t, cookie, m.now).unwrap();
            assert_eq!(f.map(|f| f.id), current);
        }
        assert!(session::accounts(t, &c[1], m.now).unwrap().is_empty());
        for id in &m.ended {
            assert!(session::switch(t, &c[0], id, false, m.now).unwrap().is_none());
        }
        let theirs = m.sessions.iter().filter(|(_, h)| h.browser != b);
        for (id, _) in theirs {
            assert!(session::switch(t, &c[0], id, false, m.now).unwrap().is_none());
        }
    }
    for c in &m.dead {
        for cookie in [main_cookie(c), Cookie::Site(&c[1])] {
            assert!(session::find(t, cookie, m.now).unwrap().is_none(), "came back");
        }
        assert!(session::accounts(t, &c[0], m.now).unwrap().is_empty());
    }
    for (s, p, _) in &m.links {
        let l = link::look(t, Purpose::NewPassword, s, m.now).unwrap();
        assert_eq!(l.unwrap().about, WHO[*p]);
        assert!(link::look(t, Purpose::ConfirmEmail, s, m.now).unwrap().is_none());
    }
    for s in &m.dead_links {
        assert!(link::look(t, Purpose::NewPassword, s, m.now).unwrap().is_none());
    }
    t.execute_batch("ROLLBACK TO look; RELEASE look").unwrap();
}

struct Walk {
    seen: HashMap<String, u32>,
    steps: u64,
    path: Vec<Do>,
}

fn walk(t: &Transaction, m: &Model, left: u32, w: &mut Walk) {
    if left == 0 || w.seen.get(&m.key()).is_some_and(|had| *had >= left) {
        return;
    }
    w.seen.insert(m.key(), left);
    for what in m.can() {
        t.execute_batch("SAVEPOINT step").unwrap();
        w.path.push(what);
        let mut next = m.clone();
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            step(t, &mut next, what);
            check(t, &next);
        }));
        assert!(ran.is_ok(), "after {:?}", w.path);
        w.steps += 1;
        walk(t, &next, left - 1, w);
        w.path.pop();
        t.execute_batch("ROLLBACK TO step; RELEASE step").unwrap();
    }
}

#[tokio::test]
async fn every_order() {
    let depth = std::env::var("DEPTH").map_or(4, |d| d.parse().unwrap());
    let s = Store::memory().unwrap();
    let steps = s
        .change(move |t| {
            for p in WHO {
                t.execute(
                    "INSERT INTO people (id, name, state, created) VALUES (?1, ?1, 'active', 0)",
                    [p],
                )?;
            }
            let m = Model {
                people: [Some(State::Active); 2],
                ..Model::default()
            };
            let (seen, path) = (HashMap::new(), Vec::new());
            let mut w = Walk { seen, steps: 0, path };
            walk(t, &m, depth, &mut w);
            Ok((w.steps, w.seen.len()))
        })
        .await
        .unwrap();
    println!("depth {depth}: {} steps, {} different states", steps.0, steps.1);
    assert!(steps.0 > 1000);
}
