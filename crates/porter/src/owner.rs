// SPDX-License-Identifier: AGPL-3.0-or-later
//! The owner's pages: people, invites, the log.

use anyhow::Result;
use axum::extract::{Form, FromRequestParts, Query};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use people::invite::{self, New};
use people::{By, No, State};
use signin::link::Purpose;
use signin::session;
use store::{DAY, Kind, Transaction, note, params};
use web::Tab;
use web::people::{self as pages, Inviting};
use web::sign::{self, Sorry, sorry};

use crate::act::{Act, address, new_link};
use crate::answer::{Answered, Broke, to};
use crate::app::{App, Shared};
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
        if !s.groups.contains(&a.cfg.owner_group) {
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

/// Names of what the groups open. Groups the pages do not give are not shown.
pub fn opens(a: &App, groups: &[String]) -> Vec<String> {
    let given = a.cfg.gives.iter().filter(|g| groups.contains(&g.group));
    given.map(|g| g.name.clone()).collect()
}

/// Who came by an invite is managed here. The others are in the configuration: here only what else they may open.
fn shown(a: &App, t: &Transaction, p: people::Person, now: i64) -> Result<pages::Person> {
    let q = "SELECT invite IS NOT NULL FROM people WHERE id = ?1";
    let guest = t.query_row(q, [&p.id], |r| r.get(0))?;
    let name = |g: &String| {
        let known = a.cfg.gives.iter().find(|o| o.group == *g);
        known.map_or_else(|| g.clone(), |o| o.name.clone())
    };
    let given = |g: &String| a.cfg.gives.iter().any(|o| o.group == *g);
    let (ticked, set): (Vec<_>, Vec<_>) = p
        .groups
        .iter()
        .cloned()
        .partition(|g| given(g) && !p.listed.contains(g));
    Ok(pages::Person {
        opens: opens(a, &ticked),
        set: set.iter().map(name).collect(),
        one_ok: !p.eased.is_empty(),
        known_as: p.known_as,
        sessions: session::of(t, &p.id, now)?.len(),
        guest,
        owner: p.groups.contains(&a.cfg.owner_group),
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
            opens: opens(&app, &i.groups),
            id: i.id,
            label: i.label,
            email: i.email,
            places: i.places,
            until: i.until,
        });
        Ok((all, invites.collect::<Vec<_>>()))
    });
    let (all, invites) = found.await?;
    v.ok(pages::list(&v.look, &all, &invites))
}

struct Groups {
    all: Vec<String>,
    /// Of these, those the configuration gives.
    listed: Vec<String>,
}

async fn person(v: &Visit, id: &str) -> Result<Option<(pages::Person, Groups)>> {
    let (app, id, now) = (v.app.clone(), id.to_string(), v.now);
    let work = move |t: &Transaction| {
        let Some(p) = people::get(t, &id)?.filter(|p| p.state != State::Removed) else {
            return Ok(None);
        };
        let groups = Groups {
            all: p.groups.clone(),
            listed: p.listed.clone(),
        };
        Ok(Some((shown(&app, t, p, now)?, groups)))
    };
    v.app.store.change(work).await
}

fn offer<'a>(a: &App, gives: &'a [pages::Give<'a>], accounts: Option<&'a pages::Accounts>) -> pages::Offer<'a> {
    pages::Offer {
        gives,
        accounts,
        mail: a.cfg.mail.is_some(),
    }
}

/// The accounts in the helper's app to choose from for `p` (nobody yet: an invite). None: there is no choice.
fn choice(a: &App, p: Option<&pages::Person>) -> Option<pages::Accounts> {
    let said = a.accounts.lock().ok()?;
    if p.is_some_and(|p| p.owner || said.taken.contains(&p.name)) {
        return None;
    }
    let mut free = said.free.clone();
    // Chosen, but not signed in with yet.
    if let Some(k) = p.and_then(|p| p.known_as.clone())
        && !free.contains(&k)
    {
        free.push(k);
    }
    let app = said.app.clone();
    (!free.is_empty()).then_some(pages::Accounts { app, free })
}

/// `Err`: not one of those, or without anything for them to see there.
fn known_as(a: &App, f: &Sent, p: Option<&pages::Person>) -> std::result::Result<Option<String>, ()> {
    if f.known_as.is_empty() {
        return Ok(None);
    }
    let there = a
        .cfg
        .inside
        .as_ref()
        .is_some_and(|i| f.gives().iter().any(|g| i.groups.contains(g)));
    let known = choice(a, p).is_some_and(|c| c.free.contains(&f.known_as));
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

/// `listed`: what somebody has from the configuration is not a tick for them.
fn gives<'a>(a: &'a App, listed: &[String]) -> Vec<pages::Give<'a>> {
    let free = a.cfg.gives.iter().filter(|g| !listed.contains(&g.group));
    let all = free.map(|g| pages::Give {
        group: &g.group,
        name: &g.name,
        about: &g.about,
    });
    all.collect()
}

pub async fn one(Owner(v): Owner, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/people/one?id={}", web::encode(&q.id)));
    let a = &v.app;
    match person(&v, &q.id).await? {
        Some((p, has)) => {
            let until = p.until.map(|u| pages::iso(u - 1)).unwrap_or_default();
            v.ok(pages::one(
                &v.look,
                &p,
                &has.all,
                &offer(a, &gives(a, &has.listed), choice(a, Some(&p)).as_ref()),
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
        Some((p, _)) if p.guest => v.ok(pages::sure(&v.look, &p)),
        _ => Ok(to("/people")),
    }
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
    let work = |t: &Transaction, by: By, id: &str, now| {
        is_guest(t, id)?;
        people::remove(t, by, id, now)
    };
    button(&v, &f, "/people", work).await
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
    let (end, account) = match (until(&f.until, v.now), known_as(a, &f, Some(&p))) {
        (Some(end), Ok(account)) => (end, account),
        (end, _) => {
            let say = if end.is_none() { past(&v) } else { no_account(&v) };
            let page = pages::one(
                &v.look,
                &p,
                &f.gives(),
                &offer(a, &gives(a, &has.listed), choice(a, Some(&p)).as_ref()),
                &f.until,
                Some(say),
            );
            return Ok(v.show(true, page));
        }
    };
    let may_choose = choice(a, Some(&p)).is_some();
    let given: Vec<(String, bool)> = a
        .cfg
        .gives
        .iter()
        .map(|g| (g.group.clone(), f.gives().contains(&g.group)))
        .collect();
    let (owners, one_ok) = (a.cfg.owner_group.clone(), !f.one_ok.is_empty());
    let work = move |t: &Transaction, by: By, id: &str, now| {
        let p = people::get(t, id)?.ok_or(No::Person)?;
        if p.state == State::Removed || p.groups.contains(&owners) {
            return Err(No::Person.into());
        }
        let guest = is_guest(t, id).is_ok();
        // Only groups the pages may give, and not where the configuration does: any other stays as it is.
        for (group, on) in &given {
            if p.listed.contains(group) {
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
    let found = found.filter(|(_, g)| !g.all.contains(&a.cfg.owner_group));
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
    v.ok(pages::invite(
        &v.look,
        &offer(a, &gives(a, &[]), choice(a, None).as_ref()),
        &Inviting::default(),
        None,
    ))
}

pub async fn invite(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let a = &v.app;
    let t = |en, es| v.look.lang.t(en, es);
    let typed = Inviting {
        name: f.name.clone(),
        email: f.email.clone(),
        gives: f.gives(),
        places: f.places.clone(),
        days: f.days.clone(),
        until: f.until.clone(),
        wait: !f.wait.is_empty(),
        one_ok: !f.one_ok.is_empty(),
        known_as: f.known_as.clone(),
    };
    let again = |say| {
        let page = pages::invite(
            &v.look,
            &offer(a, &gives(a, &[]), choice(a, None).as_ref()),
            &typed,
            Some(say),
        );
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
    let Ok(account) = known_as(a, &f, None) else {
        return again(no_account(&v));
    };
    let may: Vec<String> = a.cfg.gives.iter().map(|g| g.group.clone()).collect();
    let (act, by) = (v.act(), v.name());
    let gives = f.gives();
    let work = move |t: &Transaction| {
        act.still(t)?;
        let app = &act.app;
        let email = Some(f.email.trim()).filter(|e| !e.is_empty() && app.cfg.mail.is_some());
        let new = New {
            label: f.name.trim(),
            email,
            groups: &gives,
            one_ok: !f.one_ok.is_empty(),
            known_as: account.as_deref(),
            places: f.places.parse().unwrap_or(1),
            ask: !f.wait.is_empty(),
            person_until: end,
            until: act.now + f.days.parse().unwrap_or(7).clamp(1, 30) * DAY,
        };
        let code = invite::make(t, act.by(), &new, &may, act.now)?;
        let link = address(app, Purpose::Invite, code.expose());
        let letter = letters::invite(act.lang, &by, &opens(app, &gives), &link);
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
        act.mail(
            t,
            &to,
            letters::invite(act.lang, &by, &opens(&act.app, &i.groups), &link),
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
