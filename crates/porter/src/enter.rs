// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signing in: with a password or a key, and the second step.

use anyhow::Result;
use axum::extract::{Form, Query};
use axum::http::StatusCode;
use axum::response::Response;
use signin::key;
use signin::password::Checked;
use signin::session::{self, Cookies, Lasts};
use signin::{code, touch, tries};
use store::{Kind, OptionalExtension, Secret, Transaction, note, params, ring};
use web::encode;
use web::sign::{self, Sorry};
use zeroize::Zeroizing;

use crate::answer::{Answered, Broke, json, no, put, to, to_signin};
use crate::app::{App, Shared, now};
use crate::letters::Event;
use crate::visitor::{Asked, KNOWN, KNOWN_FOR, LANG, Sent, THEME, Visit};

/// Where sites send their visitors, as Authelia's address is: apps that sign in by themselves take the
/// place of `/api` from it.
pub async fn home(v: Visit, Query(q): Query<Asked>) -> Answered {
    let a = &v.app;
    let Some(rd) = a.cfg.target(&q.rd).map(String::from) else {
        return Ok(to(if v.session.is_some() { "/me" } else { "/signin" }));
    };
    let next = v.session.as_ref().map(|s| a.onward(s, &rd, v.ip));
    // Signed in, and the site did not see it: sending them back would go round for ever.
    match next.filter(|n| *n != rd) {
        Some(n) => Ok(to(&n)),
        None => Ok(to_signin(&rd)),
    }
}

/// Language and light or dark. Only ever back to a page of ours.
pub async fn look(Query(q): Query<Asked>) -> Response {
    // Browsers drop tabs and line ends, and read `\` as `/`.
    let plain = q.back.bytes().all(|b| b.is_ascii_graphic() && b != b'\\');
    let local = plain && q.back.starts_with('/') && !q.back.starts_with("//");
    let mut r = to(if local { &q.back } else { "/" });
    let year = Some(365 * store::DAY);
    if ["en", "es"].contains(&&q.lang[..]) {
        put(&mut r, LANG, &q.lang, None, year);
    }
    if ["light", "auto", "dark"].contains(&&q.theme[..]) {
        put(&mut r, THEME, &q.theme, None, year);
    }
    r
}

pub async fn signin_page(v: Visit, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/signin?rd={}", encode(&q.rd)));
    Ok(v.sign_in(&q.rd, "", None))
}

pub fn lasts(a: &App, keep: bool) -> Lasts {
    let s = a.cfg.sessions;
    if keep {
        Lasts {
            whole: s.whole,
            idle: s.idle,
            kept: true,
        }
    } else {
        Lasts {
            whole: s.short,
            idle: s.short,
            kept: false,
        }
    }
}

/// The one line a ban by address can count (docs/CONFIG.md). Never with what was typed.
pub fn refused(place: &str, what: &str) {
    tracing::warn!(target: "porter", ip = %place, "sign-in refused: {what}");
}

/// Past a limit. Written once in a quarter of an hour, or a flood of tries would fill the log. The owner hears
/// of it when the account is real.
pub fn blocked(t: &Transaction, now: i64, person: &str, what: &str, place: &str) -> Result<()> {
    let q = "SELECT count(*) FROM log WHERE at > ?1 - 900 AND who = ?2 AND what = ?3";
    let n: i64 = t.query_row(q, params![now, person, what], |r| r.get(0))?;
    match (n, person) {
        (0, "") => note(t, now, person, Kind::Refused, what, place),
        (0, _) => ring(t, now, person, Kind::Refused, what, place),
        _ => Ok(()),
    }
}

/// Name and password, from the page or from an app: new cookies, and one that says this browser has
/// signed in to the account before.
pub async fn by_password(
    v: &Visit,
    name: &str,
    given: Zeroizing<String>,
    keep: bool,
) -> Result<Result<(Cookies, Secret), Sorry>, Broke> {
    let a = &v.app;
    let (ip, now, place) = (v.ip, v.now, v.place());
    let (typed, known, at) = (name.to_string(), v.known.clone(), v.place());
    // Counted before the password is looked at, and in one change: many at once count too.
    let looked = a.store.change(move |t| {
        let n = people::named(t, &typed)?;
        let known = match (&n, known) {
            (Some(n), Some(k)) => t
                .query_row(
                    "SELECT 1 FROM known WHERE hash = ?1 AND person = ?2 AND until > ?3",
                    params![store::hash(&k), n.id, now],
                    |_| Ok(()),
                )
                .optional()?
                .is_some(),
            _ => false,
        };
        let allowed = tries::take(t, ip, &typed, known, now)?;
        if !allowed {
            blocked(
                t,
                now,
                n.as_ref().map_or("", |n| &n.id),
                "too many wrong passwords",
                &at,
            )?;
        }
        Ok((allowed, n, known))
    });
    let (allowed, person, known) = looked.await?;
    if !allowed {
        refused(&place, "too many tries");
        return Ok(Err(Sorry::TooMany));
    }
    let stored = person.as_ref().and_then(|n| n.password.clone());
    let checked = a.passwords.check(stored.clone(), given).await?;
    let (Checked::Right, Some(person)) = (checked, person) else {
        if checked == Checked::Busy {
            return Ok(Err(Sorry::Busy));
        }
        refused(&place, "wrong name or password");
        // What was typed is not logged: it may be a password.
        a.store
            .change(move |t| note(t, now, "", Kind::Refused, "wrong name or password", &place))
            .await?;
        return Ok(Err(Sorry::Wrong));
    };
    if person.state != people::State::Active {
        let say = if person.state == people::State::Paused {
            Sorry::Wrong
        } else {
            Sorry::Waits
        };
        return Ok(Err(say));
    }
    let (lasts, main, browser) = (lasts(a, keep), v.main.clone(), Secret::new()?);
    let (hash, typed, label) = (browser.hash(), name.to_string(), v.label.clone());
    let (act, before) = (v.act(), v.known.clone());
    let begun = a.store.change(move |t| {
        // Changed or paused while the hash was computed: start again.
        let same = people::named(t, &typed)?
            .is_some_and(|n| n.id == person.id && n.password == stored && n.state == people::State::Active);
        if !same {
            return Ok(None);
        }
        tries::give_back(t, ip, &typed, known)?;
        if let Some(old) = &before {
            // The cookie is about to be replaced: the browser's other accounts stay known in it.
            t.execute(
                "INSERT OR IGNORE INTO known (hash, person, until) SELECT ?1, person, until FROM known WHERE hash = ?2 AND person <> ?3",
                params![hash, store::hash(old), person.id],
            )?;
        }
        t.execute(
            "INSERT INTO known (hash, person, until) VALUES (?1, ?2, ?3)",
            params![hash, person.id, now + KNOWN_FOR],
        )?;
        if known {
            note(t, now, &person.id, Kind::SignIn, "signed in with a password", &place)?;
        } else {
            let what = "signed in with a password in a new browser";
            let owner = people::get(t, &person.id)?.is_some_and(|p| p.groups.owns(&act.app.cfg.owner_group));
            let say = if owner { ring } else { note };
            say(t, now, &person.id, Kind::SignIn, what, &place)?;
            act.warn(t, &person.id, Event::NewDevice)?;
        }
        session::begin(t, main.as_deref(), &person.id, false, lasts, &label, now).map(Some)
    });
    let Some(c) = begun.await? else {
        return Ok(Err(Sorry::Wrong));
    };
    Ok(Ok((c, browser)))
}

pub async fn nowhere(v: Visit) -> Answered {
    let v = v.at("/");
    let t = |en, es| v.look.lang.t(en, es);
    let (title, text) = (
        t("Nothing here", "Aquí no hay nada"),
        t("There is no such page.", "Esa página no existe."),
    );
    Ok(v.page(StatusCode::NOT_FOUND, sign::message(&v.look, title, text)))
}

pub async fn signin_password(v: Visit, Form(f): Form<Sent>) -> Answered {
    if !v.good(&f) {
        return Ok(v.sign_in(&f.rd, "", Some(Sorry::Stale)));
    }
    let (name, keep) = (f.name.trim(), !f.keep.is_empty());
    match by_password(&v, name, f.password.clone(), keep).await? {
        Err(say) => Ok(v.sign_in(&f.rd, name, Some(say))),
        Ok((c, browser)) => {
            let mut r = v.let_in(&c, &f.rd).await?;
            put(&mut r, KNOWN, browser.expose(), None, Some(KNOWN_FOR));
            Ok(r)
        }
    }
}

pub async fn signin_key_ask(v: Visit, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/signin");
    let a = &v.app;
    if !v.good(&f) {
        return Ok(no());
    }
    Ok(json(a.keys.ask_alone(&v.browser, v.now)?))
}

/// A key alone. None: not one that may.
pub async fn by_key(v: &Visit, prompt: &str, answer: &str, keep: bool) -> Result<Option<Cookies>, Broke> {
    let a = &v.app;
    let find = |c: Vec<u8>| a.store.change(move |t| key::by_cred(t, &c));
    let answered = a.keys.answer_alone(prompt, &v.browser, answer, v.now, find).await;
    let (now, main, place) = (v.now, v.main.clone(), v.place());
    let (lasts, label) = (lasts(a, keep), v.label.clone());
    let begun = match answered {
        Err(e) => {
            key_failed(v, &e).await?;
            None
        }
        Ok((person, answer)) => {
            let work = move |t: &Transaction| {
                let active = people::get(t, &person)?.is_some_and(|p| p.active(now));
                if !active || !key::used(t, &person, &answer, now)? {
                    return Ok(None);
                }
                note(t, now, &person, Kind::SignIn, "signed in with a key", &place)?;
                session::begin(t, main.as_deref(), &person, true, lasts, &label, now).map(Some)
            };
            a.store.change(work).await?
        }
    };
    Ok(begun)
}

/// A key's answer was not accepted. The owner hears of it when the key may have been copied.
pub async fn key_failed(v: &Visit, e: &anyhow::Error) -> Result<()> {
    tracing::info!("a key: {e:#}");
    if let Some(key::Copied(who)) = e.downcast_ref() {
        let (who, now, place) = (who.clone(), v.now, v.place());
        let work = move |t: &Transaction| ring(t, now, &who, Kind::Refused, key::COPIED, &place);
        v.app.store.change(work).await?;
    }
    Ok(())
}

pub async fn signin_key(v: Visit, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/signin");
    if !v.good(&f) {
        return Ok(v.sign_in(&f.rd, "", Some(Sorry::Stale)));
    }
    match by_key(&v, &f.prompt, &f.answer, !f.keep.is_empty()).await? {
        Some(c) => v.let_in(&c, &f.rd).await,
        None => Ok(v.sign_in(&f.rd, "", Some(Sorry::Key))),
    }
}

/// Codes from an app: not those a YubiKey types.
pub async fn has_app(a: &Shared, person: &str) -> Result<bool> {
    let person = person.to_string();
    let q = "SELECT EXISTS (SELECT 1 FROM codes WHERE person = ?1)";
    a.store
        .change(move |t| Ok(t.query_row(q, [&person], |r| r.get(0))?))
        .await
}

/// Which second factors somebody has: something that gives codes, and keys.
pub async fn has(a: &Shared, person: &str) -> Result<(bool, Vec<key::Key>)> {
    let person = person.to_string();
    let work = move |t: &Transaction| {
        let q =
            "SELECT EXISTS (SELECT 1 FROM codes WHERE person = ?1) OR EXISTS (SELECT 1 FROM touches WHERE person = ?1)";
        Ok((t.query_row(q, [&person], |r| r.get(0))?, key::of(t, &person)?))
    };
    a.store.change(work).await
}

pub async fn second_again(v: &Visit, person: &str, rd: &str, say: Option<Sorry>) -> Answered {
    let (code, keys) = has(&v.app, person).await?;
    let (_, rd) = v.wants(rd);
    Ok(v.show(say.is_some(), sign::second(&v.look, &rd, code, !keys.is_empty(), say)))
}

pub async fn second_page(v: Visit, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/second?rd={}", encode(&q.rd)));
    let a = &v.app;
    match &v.session {
        None => Ok(to_signin(&q.rd)),
        Some(s) if s.second_at.is_some() => Ok(to(&a.onward(s, &q.rd, v.ip))),
        Some(s) => second_again(&v, &s.person, &q.rd, None).await,
    }
}

pub async fn raised(v: &Visit, c: Option<Cookies>, rd: &str) -> Answered {
    match c {
        Some(c) => v.let_in(&c, rd).await,
        None => Ok(v.sign_in(rd, "", None)),
    }
}

/// A code from an app or a YubiKey: counted, checked, used up and noted.
pub fn code_right(
    a: &App,
    t: &Transaction,
    person: &str,
    typed: &str,
    place: &str,
    now: i64,
) -> Result<Result<(), Sorry>> {
    if !tries::take_short(t, person, now)? {
        blocked(t, now, person, "too many wrong codes, after the right password", place)?;
        return Ok(Err(Sorry::TooMany));
    }
    let right = if let Some(c) = touch::typed(typed) {
        touch::take(t, &a.seal, person, &c, now)?
    } else {
        let q = "SELECT secret FROM codes WHERE person = ?1";
        let sealed: Option<Vec<u8>> = t.query_row(q, [person], |r| r.get(0)).optional()?;
        let Some(sealed) = sealed else {
            return Ok(Err(Sorry::Code));
        };
        let secret = a.seal.open(&sealed, &code::place(person))?;
        code::take(t, person, &secret, typed, now)?
    };
    if !right {
        refused(place, "wrong code");
        note(t, now, person, Kind::Refused, "wrong code", place)?;
        return Ok(Err(Sorry::Code));
    }
    tries::clear_short(t, person)?;
    note(t, now, person, Kind::SignIn, "gave a code", place)?;
    Ok(Ok(()))
}

/// The PIN of an account to switch to.
pub async fn pin_right(
    a: &Shared,
    person: &str,
    pin: Option<String>,
    given: Zeroizing<String>,
    place: &str,
) -> Result<Result<(), Sorry>> {
    let (who, now) = (person.to_string(), now());
    let at = place.to_string();
    let allowed = a.store.change(move |t| {
        let allowed = tries::take_short(t, &who, now)?;
        if !allowed {
            blocked(t, now, &who, "too many wrong PINs", &at)?;
        }
        Ok(allowed)
    });
    if !allowed.await? {
        return Ok(Err(Sorry::TooMany));
    }
    match a.passwords.check(pin, given).await? {
        Checked::Right => {}
        Checked::Wrong => {
            refused(place, "wrong PIN");
            return Ok(Err(Sorry::Pin));
        }
        Checked::Busy => return Ok(Err(Sorry::Busy)),
    }
    let who = person.to_string();
    a.store.change(move |t| tries::clear_short(t, &who)).await?;
    Ok(Ok(()))
}

/// `Ok(None)`: not signed in, or not any more.
pub async fn second_by_code(v: &Visit, typed: String) -> Result<Result<Option<Cookies>, Sorry>, Broke> {
    let (Some(s), Some(main)) = (v.session.clone(), v.main.clone()) else {
        return Ok(Ok(None));
    };
    let (now, place, app) = (v.now, v.place(), v.app.clone());
    let done = v.app.store.change(move |t| {
        if let Err(say) = code_right(&app, t, &s.person, &typed, &place, now)? {
            return Ok(Err(say));
        }
        Ok(Ok(session::raise(t, &main, now)?))
    });
    Ok(done.await?)
}

pub async fn second_by_key(v: &Visit, prompt: &str, answer: &str) -> Result<Result<Option<Cookies>, Sorry>, Broke> {
    let (Some(s), Some(main)) = (v.session.clone(), v.main.clone()) else {
        return Ok(Ok(None));
    };
    let answered = v.app.keys.answer_second(prompt, &v.browser, &s.person, answer, v.now);
    let answer = match answered {
        Ok(x) => x,
        Err(e) => {
            key_failed(v, &e).await?;
            return Ok(Err(Sorry::Key));
        }
    };
    let (now, place) = (v.now, v.place());
    let done = v.app.store.change(move |t| {
        if !key::used(t, &s.person, &answer, now)? {
            return Ok(Err(Sorry::Key));
        }
        note(t, now, &s.person, Kind::SignIn, "gave a key", &place)?;
        Ok(Ok(session::raise(t, &main, now)?))
    });
    Ok(done.await?)
}

pub async fn second_done(v: &Visit, got: Result<Option<Cookies>, Sorry>, rd: &str) -> Answered {
    match (got, &v.session) {
        (Err(say), Some(s)) => second_again(v, &s.person, rd, Some(say)).await,
        (Ok(c), _) => raised(v, c, rd).await,
        (Err(_), None) => Ok(v.sign_in(rd, "", None)),
    }
}

pub async fn second_code(v: Visit, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/second");
    if !v.good(&f) || v.session.is_none() {
        return Ok(v.sign_in(&f.rd, "", Some(Sorry::Stale)));
    }
    let got = second_by_code(&v, f.code.clone()).await?;
    second_done(&v, got, &f.rd).await
}

pub async fn second_key_ask(v: Visit, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/second");
    let a = &v.app;
    let (true, Some(s)) = (v.good(&f), &v.session) else {
        return Ok(no());
    };
    let (_, keys) = has(a, &s.person).await?;
    Ok(json(a.keys.ask_second(&v.browser, &s.person, &keys, v.now)?))
}

pub async fn second_key(v: Visit, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/second");
    if !v.good(&f) || v.session.is_none() {
        return Ok(v.sign_in(&f.rd, "", Some(Sorry::Stale)));
    }
    let got = second_by_key(&v, &f.prompt, &f.answer).await?;
    second_done(&v, got, &f.rd).await
}
