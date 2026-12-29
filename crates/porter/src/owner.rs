// SPDX-License-Identifier: AGPL-3.0-or-later
//! The owner's pages: people, invites, the log.

use std::collections::BTreeSet;

use anyhow::{Context, Result};
use axum::extract::{Form, FromRequestParts, Query};
use axum::http::StatusCode;
use axum::http::header::SET_COOKIE;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use people::gone::{self, Gone, How};
use people::invite::{self, Invite, New};
use people::{By, No, State};
use signin::link::Purpose;
use signin::session::{self, Session};
use store::groups::{Given, Groups};
use store::{DAY, Kind, Transaction, note, params};
use web::Tab;
use web::people::{self as pages, Inviting};
use web::sign::{self, Sorry, sorry};

use crate::act::{Act, address, new_link};
use crate::answer::{Answered, Broke, to};
use crate::app::{App, Shared};
use crate::enter::{has, second_by_code, second_by_key};
use crate::letters::{self, Letter};
use crate::me::OPEN;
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

/// What asks for the key or a code again, unless the last one was minutes ago: an open browser must not be enough
/// for it (4). The address its form goes to, and what it does.
pub struct Step(pub &'static str, pub &'static str, pub &'static str);

/// Does `work` with a form, after a fresh second factor. The page that asks for one carries the form along and sends it
/// here again with the proof in it: nothing has to be filled in twice, and nobody is led anywhere.
pub async fn surely<F, W>(mut v: Visit, mut f: Sent, step: Step, back: &str, work: F) -> Answered
where
    F: FnOnce(Visit, Sent) -> W,
    W: Future<Output = Answered>,
{
    let Some(s) = v.session.clone() else {
        return Ok(to("/signin"));
    };
    // An old form does nothing, and `work` knows what to say then.
    if lately(&s, v.now) || !v.good(&f) {
        return work(v, f).await;
    }
    let (code, keys) = has(&v.app, &s.person).await?;
    if !code && keys.is_empty() {
        // Taken away since this session gave it: there they set up another.
        return Ok(to("/password"));
    }
    let got = if !f.answer.is_empty() {
        second_by_key(&v, &f.prompt, &f.answer).await?.map_err(Some)
    } else if !f.code.is_empty() {
        second_by_code(&v, std::mem::take(&mut f.code)).await?.map_err(Some)
    } else {
        Err(None)
    };
    let cookies = match got {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(to("/signin")),
        Err(say) => {
            let v = v.at(back);
            let page = pages::prove(
                &v.look,
                &pages::Proving {
                    action: step.0,
                    what: v.look.lang.t(step.1, step.2),
                    filled: &f.filled(),
                    back,
                    code,
                    key: !keys.is_empty(),
                },
                say.map(|s| sorry(&v.look, s)),
            );
            return Ok(v.show(say.is_some(), page));
        }
    };
    // From here on with what the proof gave: the old cookies are used up.
    let s = v.session_of(&cookies).await?;
    let mut new = StatusCode::OK.into_response();
    v.cookies(&mut new, &cookies);
    v.look.token = v.app.tokens.make(&v.browser, &s.id);
    f.token.clone_from(&v.look.token);
    v.main = Some(cookies.main.expose().to_string());
    v.session = Some(s);
    // Whatever comes of it, the browser gets its new cookies, or it would be signed out.
    let mut r = work(v, f).await.unwrap_or_else(IntoResponse::into_response);
    for c in new.headers().get_all(SET_COOKIE) {
        r.headers_mut().append(SET_COOKIE, c.clone());
    }
    Ok(r)
}

/// Only the second factor counts: the password alone may be somebody else's.
fn lately(s: &Session, now: i64) -> bool {
    let only = |at| Session {
        first_at: at,
        ..s.clone()
    };
    s.second_at.is_some_and(|at| only(at).fresh(now, OPEN))
}

/// What the pages say beside a group: "Music: library".
fn name_of(a: &App, group: &str) -> String {
    let Some(g) = a.cfg.gives.iter().find(|g| g.group == group) else {
        return String::new();
    };
    match &g.app {
        Some(app) if *app != g.name && !g.name.is_empty() => format!("{app}: {}", g.name),
        Some(app) => app.clone(),
        None => g.name.clone(),
    }
}

/// Of these, those where something would ask for both factors otherwise.
fn eased(a: &App, groups: &Groups) -> Vec<String> {
    let there = |g: &&String| a.may_ease(g) && a.groups.outermost(&all_given(groups)).contains(*g);
    groups.eased().iter().filter(there).cloned().collect()
}

fn all_given(groups: &Groups) -> BTreeSet<String> {
    let given = groups.given().iter().map(|g| &g.name);
    given.filter(|g| groups.that_open().contains(g)).cloned().collect()
}

/// What somebody was given: not what is in it, nor a tick that counts for nothing now.
fn direct(a: &App, groups: &Groups) -> Vec<String> {
    a.groups.outermost(&all_given(groups)).into_iter().collect()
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
    let q = "SELECT EXISTS (SELECT 1 FROM keys WHERE person = ?1) OR EXISTS (SELECT 1 FROM codes WHERE person = ?1)
             OR EXISTS (SELECT 1 FROM touches WHERE person = ?1)";
    let second = t.query_row(q, [&p.id], |r| r.get(0))?;
    let (given, eased) = (direct(a, &p.groups), eased(a, &p.groups));
    let owner = p.groups.owns(&a.cfg.owner_group);
    Ok(pages::Person {
        second,
        needs_second: owner
            || given.iter().any(|g| a.may_ease(g) && !eased.contains(g))
            || p.groups.that_open().iter().any(|g| !a.always_both(g).is_empty()),
        given,
        eased,
        known_as: p.known_as,
        sessions: session::of(t, &p.id, now)?.len(),
        guest,
        may_go: !p.configured,
        owner,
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
    gives: &'a [pages::Group<'a>],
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
        let mine = has.given();
        let eased = mine.iter().filter(|g| g.eased).map(|g| g.name.clone());
        // The default is for what the owner gives from now on, not for what somebody has.
        let new = a.cfg.gives.iter().filter(|g| g.password_enough);
        let new = new.filter(|g| !mine.iter().any(|m| m.name == g.group));
        Ticks {
            eased: eased.chain(new.map(|g| g.group.clone())).collect(),
            groups: mine.iter().filter(|g| !g.listed).map(|g| g.name.clone()).collect(),
        }
    }

    fn typed(f: &Sent) -> Self {
        Ticks {
            eased: f.eased(),
            groups: f.gives(),
        }
    }
}

/// Somebody's groups and those the owner can give: first what the configuration gave, then what is ticked, then the
/// rest in the configuration's order. What is in a group from the configuration is not there: nothing is to choose.
fn tiles<'a>(a: &'a App, has: &'a Groups, ticks: &Ticks) -> Vec<pages::Group<'a>> {
    let ticked = |g: &str| ticks.groups.iter().any(|t| t == g);
    let mut listed: Vec<&str> = has.given().iter().filter(|g| g.listed).map(|g| &g.name[..]).collect();
    listed.sort_by_key(|l| a.cfg.gives.iter().position(|g| g.group == *l).unwrap_or(usize::MAX));
    let in_one_of = |g: &str, all: &[&str]| all.iter().any(|o| a.groups.includes(o, g));
    let gives = a.cfg.gives.iter().map(|g| &g.group[..]);
    let free = gives.filter(|g| !listed.contains(g) && (ticked(g) || !in_one_of(g, &listed)));
    let mut free: Vec<&str> = free.collect();
    free.sort_by_key(|g| !ticked(g));
    let on: Vec<&str> = listed
        .iter()
        .copied()
        .chain(free.iter().copied().filter(|g| ticked(g)))
        .collect();
    let tile = |g: &&'a str| {
        let has: Vec<&'a str> = a.groups.of(g).map(|o| &o[..]).collect();
        let holds = has.iter().copied().filter(|o| !in_one_of(o, &has)).collect();
        pages::Group {
            group: g,
            name: name_of(a, g),
            ticked: ticked(g),
            fixed: listed.contains(g),
            inside: in_one_of(g, &on),
            holds,
            has,
            always: a.always_both(g),
            easy: a.may_ease(g).then(|| ticks.eased.iter().any(|e| e == g)),
        }
    };
    listed.iter().chain(&free).map(tile).collect()
}

/// What a form says: group, given, a password is enough.
fn chosen(all: &[pages::Group]) -> Vec<(String, bool, bool)> {
    let one = |g: &pages::Group| {
        let given = g.ticked || g.fixed;
        (g.group.to_string(), given, given && g.easy == Some(true))
    };
    all.iter().map(one).collect()
}

/// An owner always proves both: nothing to choose there.
fn of_owner<'a>(all: Vec<pages::Group<'a>>) -> Vec<pages::Group<'a>> {
    let fixed = all.into_iter().filter(|g| g.fixed);
    fixed.map(|g| pages::Group { easy: None, ..g }).collect()
}

pub async fn one(Owner(v): Owner, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/people/one?id={}", web::encode(&q.id)));
    let a = &v.app;
    match person(&v, &q.id).await? {
        Some((p, has)) => {
            let until = p.until.map(|u| pages::iso(u - 1)).unwrap_or_default();
            let free = choice(&v, Some(&p)).await?;
            let mut all = tiles(a, &has, &Ticks::stored(a, &has));
            if p.owner {
                all = of_owner(all);
            }
            v.ok(pages::one(
                &v.look,
                &p,
                &offer(a, &all, free.as_ref(), Some(&p)),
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
    let step = Step("/people/remove", "removing this person", "eliminar a esta persona");
    let back = page_of(&f);
    surely(v, f, step, &back, removed).await
}

async fn removed(v: Visit, f: Sent) -> Answered {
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
    let step = Step("/people/gone", "deleting it in the apps", "borrarlo en las apps");
    surely(v, f, step, "/people", deleted).await
}

async fn deleted(v: Visit, f: Sent) -> Answered {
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
    let boxes = tiles(a, &has, &Ticks::typed(&f));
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
    let given = chosen(&boxes);
    let owners = a.cfg.owner_group.clone();
    let work = move |t: &Transaction, by: By, id: &str, now| {
        let p = people::get(t, id)?.ok_or(No::Person)?;
        if p.state == State::Removed || p.groups.owns(&owners) {
            return Err(No::Person.into());
        }
        let guest = is_guest(t, id).is_ok();
        // Only what the page had to tick; any other stays as it is. Of the configuration's only whether a password is enough.
        for (group, on, one_ok) in &given {
            if p.groups.is_listed(group) {
                let q = "UPDATE groups SET one_ok = ?3 WHERE person = ?1 AND name = ?2 AND listed";
                t.execute(q, params![id, group, one_ok])?;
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
        deliver(
            &act,
            t,
            email,
            letters::with_link(p, act.lang, &who.name, act.app.site(), &link),
            link,
        )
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
    let step = Step(
        "/people/new-password",
        "a link for a new password",
        "un enlace para otra contraseña",
    );
    let what = ("New password", "Contraseña nueva");
    let back = page_of(&f);
    surely(v, f, step, &back, |v, f| send_link(v, f, Purpose::NewPassword, what)).await
}

pub async fn lost_key(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let step = Step("/people/lost-key", "a recovery link", "un enlace de recuperación");
    let what = ("Lost phone or key", "Teléfono o llave perdidos");
    let back = page_of(&f);
    surely(v, f, step, &back, |v, f| send_link(v, f, Purpose::Recover, what)).await
}

const INVITE: (&str, &str) = ("The invite", "La invitación");

pub async fn invite_page(Owner(v): Owner) -> Answered {
    let a = &v.app;
    let (free, nobody) = (choice(&v, None).await?, Groups::default());
    v.ok(pages::invite(
        &v.look,
        &offer(a, &tiles(a, &nobody, &Ticks::stored(a, &nobody)), free.as_ref(), None),
        &Inviting::default(),
        None,
    ))
}

pub async fn invite(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let step = Step("/people/invite", "making the invite", "crear la invitación");
    surely(v, f, step, "/people/invite", invited).await
}

async fn invited(v: Visit, f: Sent) -> Answered {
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
    let nobody = Groups::default();
    let boxes = tiles(a, &nobody, &Ticks::typed(&f));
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
    let easy = chosen(&boxes).into_iter().filter(|g| g.2);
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
        let days = (new.until - act.now) / DAY;
        let letter = letters::invite(act.lang, &by, Some(days), app.site(), &link);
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
    let step = Step(
        "/people/invite/link",
        "a new link for the invite",
        "otro enlace para la invitación",
    );
    surely(v, f, step, "/people", linked).await
}

async fn linked(v: Visit, f: Sent) -> Answered {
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
        let days = (i.until - act.now + DAY - 1) / DAY;
        act.mail(
            t,
            &to,
            letters::invite(act.lang, &by, Some(days), act.app.site(), &link),
        )?;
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
