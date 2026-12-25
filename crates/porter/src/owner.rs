// SPDX-License-Identifier: AGPL-3.0-or-later
//! The owner's pages: people, invites, the log.

use std::collections::BTreeSet;

use anyhow::{Context, Result};
use axum::extract::{Form, FromRequestParts, Query};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use people::gone::{self, Gone, How};
use people::invite::{self, Invite, New};
use people::{By, No, State};
use signin::link::Purpose;
use signin::session;
use store::groups::{Given, Groups};
use store::{DAY, Kind, Transaction, note, params};
use web::Tab;
use web::people::{self as pages, Enough, Inviting};
use web::sign::{self, Sorry, sorry};

use crate::act::{Act, address, new_link};
use crate::answer::{Answered, Broke, to};
use crate::app::{App, Shared};
use crate::config::Give;
use crate::letters::{self, Letter};
use crate::tell;
use crate::visitor::{Asked, Sent, Visit};

/// The owner, with two factors, at home if the configuration says so. Everybody else gets the same
/// "not for this account", whatever they asked for.
pub struct Owner(pub Visit);

impl FromRequestParts<Shared> for Owner {
    type Rejection = Response;

    async fn from_request_parts(r: &mut Parts, a: &Shared) -> Result<Self, Response> {
        let mut v = Visit::from_request_parts(r, a).await.map_err(Broke::into_response)?;
        let Some(s) = &v.session else {
            return Err(to("/signin"));
        };
        if !s.groups.owns(&a.cfg.owner_group) {
            let page = sign::refused(&v.look, "porter/people", "");
            return Err(v.page(StatusCode::FORBIDDEN, page));
        }
        if a.cfg.people_at_home_only && !a.cfg.at_home(v.ip) {
            let t = |en, es| v.look.lang.t(en, es);
            let (title, text) = (
                t("Only at home", "Solo en casa"),
                t(
                    "This page opens on the home network.",
                    "Esta página se abre en la red de casa.",
                ),
            );
            return Err(v.page(StatusCode::FORBIDDEN, sign::message(&v.look, title, text)));
        }
        if s.second_at.is_none() {
            return Err(a.second_for("/people"));
        }
        v.look.tab = Some(Tab::People);
        Ok(Owner(v))
    }
}

/// What the pages call a group: as in "Music: library", or as the configuration does.
fn name_of(a: &App, group: &str) -> String {
    let Some(g) = a.cfg.gives.iter().find(|g| g.group == group) else {
        return group.into();
    };
    match &g.app {
        Some(app) if *app != g.name && !g.name.is_empty() => format!("{app}: {}", g.name),
        Some(app) => app.clone(),
        None => g.name.clone(),
    }
}

/// The same for many, one per app: "Films: old, new". Of an app's levels only the highest.
fn words(a: &App, groups: &BTreeSet<String>) -> Vec<String> {
    let highest = a.groups.highest(groups);
    let mut all: Vec<(Option<&str>, String)> = Vec::new();
    for g in a.cfg.gives.iter().filter(|g| highest.contains(&g.group)) {
        let app = g.app.as_deref().filter(|app| *app != g.name && !g.name.is_empty());
        match all.iter_mut().find(|(x, _)| app.is_some() && *x == app) {
            Some((_, said)) => {
                said.push_str(", ");
                said.push_str(&g.name);
            }
            None => all.push((app, name_of(a, &g.group))),
        }
    }
    let unnamed = highest.iter().filter(|g| !a.cfg.gives.iter().any(|o| o.group == **g));
    all.into_iter().map(|(_, said)| said).chain(unnamed.cloned()).collect()
}

/// Of these, those that would ask for both factors, in words.
fn eased(a: &App, groups: &Groups) -> Vec<String> {
    words(a, &groups.eased().iter().filter(|g| a.both(g)).cloned().collect())
}

/// What somebody was given, in words: not what comes with it, nor a tick that counts for nothing now.
fn direct(a: &App, groups: &Groups) -> Vec<String> {
    let given = groups.given().iter().map(|g| &g.name);
    let given = given.filter(|g| groups.that_open().contains(g)).cloned().collect();
    words(a, &a.groups.outermost(&given))
}

/// As somebody would have them who comes with it.
fn of_invite(a: &App, i: &Invite) -> Groups {
    let one = |g: &String| Given {
        name: g.clone(),
        listed: false,
        eased: i.eased.contains(g),
    };
    let there = i.groups.iter().filter(|g| a.cfg.gives.iter().any(|o| o.group == **g));
    Groups::new(there.map(one).collect(), &a.groups)
}

/// Who came by an invite is managed here. The others are in the configuration: here only what else they may open.
fn shown(a: &App, t: &Transaction, p: people::Person, now: i64) -> Result<pages::Person> {
    let q = "SELECT invite IS NOT NULL FROM people WHERE id = ?1";
    let guest = t.query_row(q, [&p.id], |r| r.get(0))?;
    // Of an app only the highest level they have, or "library" would read as if an administrator had no more.
    let highest = a.groups.highest(&p.groups.that_open().iter().cloned().collect());
    let listed = p.groups.given().iter().filter(|g| g.listed);
    let set = listed.map(|g| {
        let with = a.groups.of(&g.name).filter(|o| highest.contains(o)).cloned().collect();
        (name_of(a, &g.name), words(a, &with))
    });
    Ok(pages::Person {
        given: direct(a, &p.groups),
        set: set.collect(),
        eased: eased(a, &p.groups),
        known_as: p.known_as,
        sessions: session::of(t, &p.id, now)?.len(),
        guest,
        may_go: !p.configured,
        owner: p.groups.owns(&a.cfg.owner_group),
        id: p.id,
        name: p.name,
        email: p.email,
        email_ok: p.email_ok,
        state: p.state.name(),
        until: p.until,
    })
}

pub async fn list(Owner(v): Owner) -> Answered {
    let a = &v.app;
    let (app, now) = (a.clone(), v.now);
    let found = a.store.change(move |t| {
        let here = |p: &people::Person| p.state != State::Removed;
        let all = people::all(t)?.into_iter().filter(here).map(|p| shown(&app, t, p, now));
        let all = all.collect::<Result<Vec<_>>>()?;
        let invites = invite::open(t, now)?.into_iter().map(|i| pages::Invite {
            given: direct(&app, &of_invite(&app, &i)),
            eased: eased(&app, &of_invite(&app, &i)),
            id: i.id,
            label: i.label,
            email: i.email,
            places: i.places,
            until: i.until,
        });
        let gone = gone::all(t)?.into_iter().map(|g| pages::Gone {
            apps: ends(&app, &g),
            deleted: g.how == How::Delete,
            id: g.id,
            name: g.name,
            at: g.at,
        });
        Ok((all, invites.collect::<Vec<_>>(), gone.collect::<Vec<_>>()))
    });
    let (all, invites, gone) = found.await?;
    v.ok(pages::list(&v.look, &all, &invites, &gone))
}

/// How far each app they ever had is. One that has said nothing yet is there too, and one whose helper is no more.
fn ends(a: &App, g: &Gone) -> Vec<(String, pages::End)> {
    let silent = a
        .followers_of(&g.held)
        .into_iter()
        .filter(|a| !g.said.iter().any(|s| s.app == *a));
    let silent = silent.map(|a| (a, pages::End::Waiting)).collect::<Vec<_>>();
    let said = g.said.iter().map(|s| {
        let end = if s.done { pages::End::Done } else { pages::End::Failed };
        (s.app.clone(), end(s.text.clone()))
    });
    let mut all: Vec<_> = said.chain(silent).collect();
    all.sort_by(|x, y| x.0.cmp(&y.0));
    all
}

async fn person(v: &Visit, id: &str) -> Result<Option<(pages::Person, Groups)>> {
    let (app, id, now) = (v.app.clone(), id.to_string(), v.now);
    let work = move |t: &Transaction| {
        let Some(p) = people::get(t, &id)?.filter(|p| p.state != State::Removed) else {
            return Ok(None);
        };
        let groups = p.groups.clone();
        Ok(Some((shown(&app, t, p, now)?, groups)))
    };
    v.app.store.change(work).await
}

fn offer<'a>(
    a: &App,
    gives: &'a [pages::Row<'a>],
    accounts: Option<&'a pages::Accounts>,
    p: Option<&pages::Person>,
) -> pages::Offer<'a> {
    let has = p.and_then(|p| {
        let said = a.accounts.lock().ok()?;
        let name = said.has.get(&p.name).filter(|n| !n.is_empty())?;
        Some((said.app.clone(), name.clone()))
    });
    pages::Offer {
        gives,
        accounts,
        has,
        mail: a.cfg.mail.is_some(),
    }
}

/// The accounts in the helper's app to choose from for `p` (nobody yet: an invite). None: there is no choice.
async fn choice(v: &Visit, p: Option<&pages::Person>) -> Result<Option<pages::Accounts>> {
    let said = v.app.accounts.lock().map(|s| s.clone()).unwrap_or_default();
    if p.is_some_and(|p| p.owner || said.has.contains_key(&p.name)) {
        return Ok(None);
    }
    let (id, now) = (p.map(|p| p.id.clone()).unwrap_or_default(), v.now);
    let others = v.app.store.change(move |t| invite::chosen(t, &id, now)).await?;
    let mut free = said.free;
    free.retain(|n| !others.contains(n));
    // Chosen, but not signed in with yet.
    if let Some(k) = p.and_then(|p| p.known_as.clone())
        && !free.contains(&k)
    {
        free.push(k);
    }
    Ok((!free.is_empty()).then_some(pages::Accounts { app: said.app, free }))
}

/// `Err`: not one of those, or without anything for them to see there.
fn known_as(a: &App, f: &Sent, choice: Option<&pages::Accounts>) -> std::result::Result<Option<String>, ()> {
    if f.known_as.is_empty() {
        return Ok(None);
    }
    let ticked = f.gives();
    let all = a.groups.with(ticked.iter().map(|g| &g[..]));
    let there = a
        .cfg
        .inside
        .as_ref()
        .is_some_and(|i| i.groups.iter().any(|g| all.contains(g)));
    let known = choice.is_some_and(|c| c.free.contains(&f.known_as));
    if there && known {
        Ok(Some(f.known_as.clone()))
    } else {
        Err(())
    }
}

fn no_account(v: &Visit) -> &'static str {
    v.look.lang.t(
        "To link the account they had, tick something of that app too. The account must still be free.",
        "Para enlazar la cuenta que ya tenían, marca también algo de esa app. La cuenta debe seguir libre.",
    )
}

/// What is chosen on a page: as it is stored, or as a form says.
struct Ticks {
    groups: Vec<String>,
    /// Groups where a password is enough, also those that are not ticked: so it is if they are.
    eased: Vec<String>,
}

impl Ticks {
    fn stored(a: &App, has: &Groups) -> Self {
        let mine: Vec<_> = has.given().iter().filter(|g| !g.listed).collect();
        let eased = mine.iter().filter(|g| g.eased).map(|g| g.name.clone());
        // The default is for what the owner gives from now on, not for what somebody has.
        let new = a.cfg.gives.iter().filter(|g| g.password_enough);
        let new = new.filter(|g| !mine.iter().any(|m| m.name == g.group));
        Ticks {
            eased: eased.chain(new.map(|g| g.group.clone())).collect(),
            groups: mine.iter().map(|g| g.name.clone()).collect(),
        }
    }

    fn typed(a: &App, f: &Sent) -> Self {
        let said = f.eased();
        let easy = |all: &[&Give], g: &Give| {
            let box_of = if each(all) { &g.group } else { &all[0].group };
            said.contains(box_of)
        };
        let all = by_app(a);
        let eased = all.iter().flat_map(|(_, all)| all.iter().filter(|g| easy(all, g)));
        Ticks {
            eased: eased.map(|g| g.group.clone()).collect(),
            groups: f.gives(),
        }
    }
}

/// Does each group of an app have its own "a password is enough"? Usually the app has one. Where only some of its groups
/// start with it, one for all would carry it over from "as a guest" to "library".
fn each(all: &[&Give]) -> bool {
    let easy = all.iter().filter(|g| g.password_enough).count();
    easy > 0 && easy < all.len()
}

/// The groups of one app, in the order of the configuration; of levels, the lowest first. Without `app` each is alone.
fn by_app(a: &App) -> Vec<(bool, Vec<&Give>)> {
    let mut all: Vec<(bool, Vec<&Give>)> = Vec::new();
    for g in &a.cfg.gives {
        match all.iter_mut().find(|(_, o)| g.app.is_some() && o[0].app == g.app) {
            Some((_, o)) => o.push(g),
            None => all.push((false, vec![g])),
        }
    }
    for (levels, all) in &mut all {
        let below = |x: &Give, y: &Give| a.groups.includes(&y.group, &x.group);
        *levels = all.len() > 1
            && all
                .iter()
                .enumerate()
                .all(|(n, x)| all[..n].iter().all(|y| below(x, y) || below(y, x)));
        if *levels {
            all.sort_by_key(|g| a.groups.of(&g.group).count());
        }
    }
    all
}

/// What to give to somebody, app by app. What they have through another group is there to be read, and an app where
/// the configuration leaves nothing to choose is not there at all: `set` says that on their page.
fn rows<'a>(a: &'a App, has: &Groups, ticks: &Ticks) -> Vec<pages::Row<'a>> {
    let ticked = |g: &str| ticks.groups.iter().any(|t| t == g);
    let listed: Vec<&str> = has.given().iter().filter(|g| g.listed).map(|g| &g.name[..]).collect();
    let all = by_app(a).into_iter().filter_map(|(levels, all)| {
        let here = |g: &str| all.iter().any(|o| o.group == g);
        // Another level is another choice of the same, and not a group it comes with.
        let others = ticks.groups.iter().map(|g| &g[..]).filter(|g| !(levels && here(g)));
        let others: Vec<&str> = listed.iter().copied().chain(others).collect();
        let inside = |g: &str| {
            let from = others
                .iter()
                .filter(|o| **o == g && listed.contains(o) || a.groups.includes(o, g));
            from.map(|o| name_of(a, o)).collect::<Vec<_>>()
        };
        let set = |g: &Give| listed.iter().any(|l| *l == g.group || a.groups.includes(l, &g.group));
        if all.iter().all(|g| set(g)) {
            return None;
        }
        let asks: Vec<_> = all.iter().filter(|g| a.both(&g.group)).collect();
        let easy = |g: &str| ticks.eased.iter().any(|e| e == g);
        // What opens the app besides, and with both factors.
        let mut stricter: Vec<String> = Vec::new();
        for o in others.iter().filter(|o| listed.contains(o) || !here(o) && !easy(o)) {
            if asks.iter().any(|g| **o == g.group || a.groups.includes(o, &g.group)) {
                stricter.push(name_of(a, o));
            }
        }
        let enough = if asks.is_empty() {
            Enough::Always
        } else if stricter.is_empty() && each(&all) {
            Enough::Each
        } else if stricter.is_empty() {
            let mut chosen = asks.iter().filter(|g| ticked(&g.group)).peekable();
            Enough::Chosen(match chosen.peek() {
                Some(_) => chosen.all(|g| easy(&g.group)),
                None => asks.iter().all(|g| easy(&g.group)),
            })
        } else {
            Enough::Never(stricter)
        };
        let choices = all.iter().map(|g| pages::Choice {
            group: &g.group,
            name: &g.name,
            about: &g.about,
            ticked: ticked(&g.group),
            easy: (enough == Enough::Each && a.both(&g.group)).then(|| easy(&g.group)),
            inside: inside(&g.group),
            brings: words(a, &a.groups.of(&g.group).filter(|o| !here(o)).cloned().collect()),
            has: a.groups.of(&g.group).map(|g| &g[..]).collect(),
        });
        Some(pages::Row {
            app: all[0].app.as_deref().unwrap_or(&all[0].name),
            levels,
            all: choices.collect(),
            enough,
        })
    });
    all.collect()
}

/// What a form's rows give: group, given, a password is enough. Not what the configuration gives them already.
fn chosen(a: &App, has: &Groups, rows: &[pages::Row]) -> Vec<(String, bool, bool)> {
    let all = rows.iter().flat_map(|r| r.all.iter().map(move |c| (r, c)));
    let all = all.filter(|(_, c)| !has.is_listed(c.group));
    all.map(|(r, c)| {
        let easy = r.enough == Enough::Chosen(true) || c.easy == Some(true);
        let easy = c.ticked && easy && a.both(c.group);
        (c.group.to_string(), c.ticked, easy)
    })
    .collect()
}

pub async fn one(Owner(v): Owner, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/people/one?id={}", web::encode(&q.id)));
    let a = &v.app;
    match person(&v, &q.id).await? {
        Some((p, has)) => {
            let until = p.until.map(|u| pages::iso(u - 1)).unwrap_or_default();
            let free = choice(&v, Some(&p)).await?;
            v.ok(pages::one(
                &v.look,
                &p,
                &offer(a, &rows(a, &has, &Ticks::stored(a, &has)), free.as_ref(), Some(&p)),
                &until,
                None,
            ))
        }
        None => Ok(to("/people")),
    }
}

pub async fn sure(Owner(v): Owner, Query(q): Query<Asked>) -> Answered {
    let v = v.at("/people");
    match person(&v, &q.id).await? {
        Some((p, _)) if p.may_go => v.ok(pages::sure(&v.look, &removing(&v, p).await?, None)),
        _ => Ok(to("/people")),
    }
}

async fn removing(v: &Visit, p: pages::Person) -> Result<pages::Removing> {
    let id = p.id.clone();
    let held = v.app.store.change(move |t| store::groups::held(t, &id)).await?;
    let apps = v.app.followers_of(&held);
    Ok(pages::Removing {
        id: p.id,
        name: p.name,
        archived: false,
        apps,
        before: p.known_as,
    })
}

/// Deleting takes everything they had, so the name is typed.
fn name_missing(v: &Visit) -> &'static str {
    v.look.lang.t(
        "Nothing was changed. To delete, type the name as it is written here.",
        "No se ha cambiado nada. Para borrar, escribe el nombre como está aquí.",
    )
}

/// One of the buttons: does `f` as one change, then goes to `then`.
async fn button<F>(v: &Visit, f: &Sent, then: &str, work: F) -> Answered
where
    F: FnOnce(&Transaction, By, &str, i64) -> Result<()> + Send + 'static,
{
    if !v.good(f) {
        return Ok(to("/people"));
    }
    let (id, act) = (f.id.clone(), v.act());
    let done = v.app.store.change(move |t| {
        act.still(t)?;
        work(t, act.by(), &id, act.now)
    });
    let done = done.await;
    match done {
        // Pressed twice, or on an old page: the list shows how things are.
        Err(e) if e.downcast_ref::<No>().is_some() => Ok(to("/people")),
        Err(e) => Err(e.into()),
        Ok(()) => Ok(to(then)),
    }
}

pub fn is_guest(t: &Transaction, id: &str) -> Result<()> {
    let q = "SELECT count(*) FROM people WHERE id = ?1 AND invite IS NOT NULL";
    let n: i64 = t.query_row(q, [id], |r| r.get(0))?;
    if n == 1 { Ok(()) } else { Err(No::Person.into()) }
}

/// Whoever the configuration still names would only be left out of it, with an error at every start.
fn may_go(t: &Transaction, id: &str) -> Result<()> {
    match people::get(t, id)? {
        Some(p) if !p.configured => Ok(()),
        _ => Err(No::Person.into()),
    }
}

/// `porter remove`, on the server.
pub async fn remove_here(app: &App, name: &str, how: How) -> Result<()> {
    let (name, now) = (name.to_string(), crate::app::now());
    let work = move |t: &Transaction| {
        let all = people::all(t)?;
        let p = all.iter().find(|p| p.name == name && p.state != State::Removed);
        let id = &p.context("nobody of this name")?.id;
        may_go(t, id).context("still in the configuration: take them out there first")?;
        people::remove(t, By { id: "", place: "" }, id, how, now)
    };
    app.store.change(work).await
}

fn page_of(f: &Sent) -> String {
    format!("/people/one?id={}", web::encode(&f.id))
}

pub async fn pause(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    button(&v, &f, &page_of(&f), people::pause).await
}

pub async fn resume(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    button(&v, &f, &page_of(&f), people::resume).await
}

pub async fn let_in(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    button(&v, &f, "/people", people::let_in).await
}

pub async fn remove(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let v = v.at(format!("/people/remove?id={}", web::encode(&f.id)));
    let how = if f.how == "delete" { How::Delete } else { How::Archive };
    if how == How::Delete {
        let Some((p, _)) = person(&v, &f.id).await?.filter(|(p, _)| p.may_go) else {
            return Ok(to("/people"));
        };
        if f.name.trim() != p.name {
            let page = pages::sure(&v.look, &removing(&v, p).await?, Some(name_missing(&v)));
            return Ok(v.show(true, page));
        }
    }
    let work = move |t: &Transaction, by: By, id: &str, now| {
        may_go(t, id)?;
        people::remove(t, by, id, how, now)
    };
    button(&v, &f, "/people", work).await
}

/// Removed and archived, and in an app still: what is asked before it is deleted.
async fn archived(v: &Visit, id: &str) -> Result<Option<pages::Removing>> {
    let all = v.app.store.change(gone::all).await?;
    let found = all.into_iter().find(|g| g.id == id && g.how == How::Archive);
    let theirs = found.map(|g| (v.app.followers_of(&g.held), g));
    Ok(theirs
        .filter(|(apps, _)| !apps.is_empty())
        .map(|(apps, g)| pages::Removing {
            id: g.id,
            name: g.name,
            archived: true,
            apps,
            before: g.known_as,
        }))
}

pub async fn gone_page(Owner(v): Owner, Query(q): Query<Asked>) -> Answered {
    let v = v.at("/people");
    match archived(&v, &q.id).await? {
        Some(r) => v.ok(pages::sure(&v.look, &r, None)),
        None => Ok(to("/people")),
    }
}

pub async fn gone(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let v = v.at(format!("/people/gone?id={}", web::encode(&f.id)));
    let Some(r) = archived(&v, &f.id).await? else {
        return Ok(to("/people"));
    };
    if f.name.trim() != r.name {
        return Ok(v.show(true, pages::sure(&v.look, &r, Some(name_missing(&v)))));
    }
    button(&v, &f, "/people", gone::delete).await
}

pub async fn sign_out(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let work = |t: &Transaction, by: By, id: &str, now| {
        session::end_all(t, id, None, now)?;
        t.execute("DELETE FROM tokens WHERE person = ?1", [id])?;
        t.execute("DELETE FROM links WHERE about = ?1", [id])?;
        note(
            t,
            now,
            by.id,
            Kind::SignIn,
            &format!("ended every session and token of {id}"),
            by.place,
        )
    };
    button(&v, &f, &page_of(&f), work).await
}

fn past(v: &Visit) -> &'static str {
    v.look.lang.t(
        "Choose a day from today to ten years from now.",
        "Elige un día entre hoy y dentro de diez años.",
    )
}

/// A date from a form, as the end of that day; empty: no end. `None`: not a date, or past.
fn until(text: &str, now: i64) -> Option<Option<i64>> {
    if text.is_empty() {
        return Some(None);
    }
    // The pages know how to write a day; looking for it saves a second calendar.
    let today = now.div_euclid(DAY);
    let found = (today..today + 3660).find(|d| pages::iso(d * DAY) == text);
    found.map(|d| Some((d + 1) * DAY))
}

pub async fn set_opens(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let v = v.at(page_of(&f));
    let a = &v.app;
    let Some((p, has)) = person(&v, &f.id).await? else {
        return Ok(to("/people"));
    };
    let free = choice(&v, Some(&p)).await?;
    let boxes = rows(a, &has, &Ticks::typed(a, &f));
    let (end, account) = match (until(&f.until, v.now), known_as(a, &f, free.as_ref())) {
        (Some(end), Ok(account)) => (end, account),
        (end, _) => {
            let say = if end.is_none() { past(&v) } else { no_account(&v) };
            let page = pages::one(
                &v.look,
                &p,
                &offer(a, &boxes, free.as_ref(), Some(&p)),
                &f.until,
                Some(say),
            );
            return Ok(v.show(true, page));
        }
    };
    let may_choose = free.is_some();
    let given = chosen(a, &has, &boxes);
    let owners = a.cfg.owner_group.clone();
    let work = move |t: &Transaction, by: By, id: &str, now| {
        let p = people::get(t, id)?.ok_or(No::Person)?;
        if p.state == State::Removed || p.groups.owns(&owners) {
            return Err(No::Person.into());
        }
        let guest = is_guest(t, id).is_ok();
        // Only what the page had to tick, and not where the configuration gives it: any other stays as it is.
        for (group, on, one_ok) in &given {
            if p.groups.is_listed(group) {
                continue;
            }
            t.execute("DELETE FROM groups WHERE person = ?1 AND name = ?2", [id, group])?;
            if *on {
                let q = "INSERT INTO groups (person, name, one_ok) VALUES (?1, ?2, ?3)";
                t.execute(q, params![id, group, one_ok])?;
            }
        }
        // How long somebody in the configuration stays is said there.
        if guest {
            t.execute("UPDATE people SET until = ?2 WHERE id = ?1", params![id, end])?;
        }
        if may_choose {
            t.execute("UPDATE people SET known_as = ?2 WHERE id = ?1", params![id, account])?;
        }
        note(
            t,
            now,
            by.id,
            Kind::People,
            &format!("changed what {id} may open"),
            by.place,
        )
    };
    button(&v, &f, &page_of(&f), work).await
}

/// To a new password, or past a lost phone or key.
async fn send_link(v: Visit, f: Sent, p: Purpose, what: (&str, &str)) -> Answered {
    let v = v.at("/people");
    let a = &v.app;
    let found = person(&v, &f.id)
        .await?
        .filter(|(p, _)| v.good(&f) && p.state == State::Active.name());
    // For an owner's account: with "forgot", or on the server. An open browser must not be enough (4).
    let found = found.filter(|(_, g)| !g.owns(&a.cfg.owner_group));
    let Some((who, _)) = found else {
        return Ok(to("/people"));
    };
    let act = v.act();
    let work = move |t: &Transaction| {
        act.still(t)?;
        act.note(t, Kind::Ways, &format!("made a link for {}: {p:?}", who.id))?;
        let link = new_link(t, &act.app, p, &who.id, "", act.now)?;
        let email = who.email.filter(|_| who.email_ok);
        deliver(&act, t, email, letters::with_link(p, act.lang, &link), link)
    };
    let link = a.store.change(work).await?;
    show(&v, link, what, &page_of(&f))
}

/// By mail to a confirmed address if there is one, and to the owner's screen otherwise.
fn deliver(act: &Act, t: &Transaction, to: Option<String>, l: Letter, link: String) -> Result<Option<String>> {
    match to.filter(|_| act.app.cfg.mail.is_some()) {
        Some(to) => act.mail(t, &to, l).map(|()| None),
        None => Ok(Some(link)),
    }
}

fn show(v: &Visit, link: Option<String>, (en, es): (&str, &str), then: &str) -> Answered {
    match link {
        Some(link) => v.ok(pages::link(&v.look, v.look.lang.t(en, es), &link)),
        None => Ok(to(then)),
    }
}

pub async fn new_password(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    send_link(v, f, Purpose::NewPassword, ("New password", "Contraseña nueva")).await
}

pub async fn lost_key(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    send_link(
        v,
        f,
        Purpose::Recover,
        ("Lost phone or key", "Teléfono o llave perdidos"),
    )
    .await
}

const INVITE: (&str, &str) = ("The invite", "La invitación");

pub async fn invite_page(Owner(v): Owner) -> Answered {
    let a = &v.app;
    let (free, nobody) = (choice(&v, None).await?, Groups::default());
    v.ok(pages::invite(
        &v.look,
        &offer(a, &rows(a, &nobody, &Ticks::stored(a, &nobody)), free.as_ref(), None),
        &Inviting::default(),
        None,
    ))
}

pub async fn invite(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let a = &v.app;
    let t = |en, es| v.look.lang.t(en, es);
    let written = Inviting {
        name: f.name.clone(),
        email: f.email.clone(),
        places: f.places.clone(),
        days: f.days.clone(),
        until: f.until.clone(),
        wait: !f.wait.is_empty(),
        known_as: f.known_as.clone(),
    };
    let boxes = rows(a, &Groups::default(), &Ticks::typed(a, &f));
    let free = choice(&v, None).await?;
    let again = |say| {
        let page = pages::invite(&v.look, &offer(a, &boxes, free.as_ref(), None), &written, Some(say));
        Ok(v.page(StatusCode::FORBIDDEN, page))
    };
    if !v.good(&f) {
        return again(sorry(&v.look, Sorry::Stale));
    }
    if f.gives().is_empty() {
        return again(t("Choose what they may open.", "Elige qué podrá abrir."));
    }
    let Some(end) = until(&f.until, v.now) else {
        return again(past(&v));
    };
    let Ok(account) = known_as(a, &f, free.as_ref()) else {
        return again(no_account(&v));
    };
    let may: Vec<String> = a.cfg.gives.iter().map(|g| g.group.clone()).collect();
    let (act, by) = (v.act(), v.name());
    let gives = f.gives();
    let easy = chosen(a, &Groups::default(), &boxes).into_iter().filter(|g| g.2);
    let eased: Vec<_> = easy.map(|g| g.0).collect();
    let work = move |t: &Transaction| {
        act.still(t)?;
        let app = &act.app;
        let email = Some(f.email.trim()).filter(|e| !e.is_empty() && app.cfg.mail.is_some());
        let new = New {
            label: f.name.trim(),
            email,
            groups: &gives,
            eased: &eased,
            known_as: account.as_deref(),
            places: f.places.parse().unwrap_or(1),
            ask: !f.wait.is_empty(),
            person_until: end,
            until: act.now + f.days.parse().unwrap_or(7).clamp(1, 30) * DAY,
        };
        let code = invite::make(t, act.by(), &new, &may, act.now)?;
        let link = address(app, Purpose::Invite, code.expose());
        let letter = letters::invite(act.lang, &by, &link);
        deliver(&act, t, email.map(String::from), letter, link)
    };
    match a.store.change(work).await {
        Err(e) if e.downcast_ref() == Some(&No::BadEmail) => {
            again(t("That is not an email address.", "Eso no es un correo."))
        }
        Err(e) => Err(e.into()),
        Ok(link) => show(&v, link, INVITE, "/people"),
    }
}

pub async fn invite_close(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    button(&v, &f, "/people", invite::close).await
}

pub async fn invite_link(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/people");
    let a = &v.app;
    if !v.good(&f) {
        return Ok(to("/people"));
    }
    let (act, by) = (v.act(), v.name());
    let work = move |t: &Transaction| {
        act.still(t)?;
        let Some(i) = invite::open(t, act.now)?.into_iter().find(|i| i.id == f.id) else {
            return Err(No::Link.into());
        };
        let code = invite::new_link(t, act.by(), &i.id, act.now)?;
        let link = address(&act.app, Purpose::Invite, code.expose());
        let Some(to) = i.email else { return Ok(Some(link)) };
        // Sent by mail: again there only, or the address would prove nothing.
        act.mail(t, &to, letters::invite(act.lang, &by, &link))?;
        Ok(None)
    };
    match a.store.change(work).await {
        Err(e) if e.downcast_ref::<No>().is_some() => Ok(to("/people")),
        Err(e) => Err(e.into()),
        Ok(link) => show(&v, link, INVITE, "/people"),
    }
}

/// Lines on one page of the log.
const PAGE: u8 = 100;

pub async fn log(Owner(v): Owner, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!(
        "/people/log?kind={}&id={}&before={}",
        web::encode(&q.kind),
        web::encode(&q.id),
        web::encode(&q.before)
    ));
    let before: i64 = q.before.parse().unwrap_or(i64::MAX);
    let (kind, who) = (q.kind.clone(), q.id.clone());
    let found = v.app.store.change(move |t| {
        let some = "WHERE id < ?1 AND (?2 = '' OR kind = ?2) AND (?3 = '' OR who = ?3) ORDER BY id DESC LIMIT ?4";
        // One more, to know whether there are older ones.
        let lines = tell::lines(t, some, params![before, kind, who, PAGE + 1])?;
        let mut all = t.prepare("SELECT id, name FROM people ORDER BY name")?;
        let all = all.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok((lines, all.collect::<Result<Vec<_>, _>>()?))
    });
    let (mut lines, people) = found.await?;
    let older = lines.len() > PAGE.into();
    lines.truncate(PAGE.into());
    let filter = pages::Filter {
        kind: &q.kind,
        who: &q.id,
        people: &people,
        older: lines.last().filter(|_| older).map(|l| l.id),
    };
    let lines = lines.into_iter().map(|l| pages::Line {
        at: l.at,
        who: l.who,
        what: l.what,
        place: l.place,
    });
    v.ok(pages::log(&v.look, &lines.collect::<Vec<_>>(), &filter))
}
