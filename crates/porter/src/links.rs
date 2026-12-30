// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pages for people without an account, or who cannot get into it: joining with an invite, a new
//! password, a confirmed email, and a lost phone or key.
//!
//! The link for a lost phone or key takes the second factors away; the password is still asked
//! afterwards. It goes to a confirmed email, but only for somebody who has just given the password; or the
//! owner makes one and passes it on. For the owner's own account: on the server only.

use anyhow::{Context, Result};
use axum::extract::{Form, Query};
use axum::http::StatusCode;
use axum::response::Response;
use people::No;
use people::invite;
use signin::link::{self, Purpose};
use signin::tries;
use store::{DAY, Kind, OptionalExtension, Transaction, note};
use web::people as pages;
use web::sign::{self, Sorry, sorry};

use crate::act::{address, new_link};
use crate::answer::{Answered, to};
use crate::app::{Shared, now};
use crate::enter::refused;
use crate::letters::Event;
use crate::visitor::{Asked, Sent, Visit};

fn gone(v: &Visit) -> Response {
    if v.counts {
        refused(&v.place(), "a link that does not work");
    }
    let t = |en, es| v.look.lang.t(en, es);
    let text = t(
        "It was used, closed, or is too old. Ask for a new one.",
        "Ya se usó, se cerró o es demasiado antiguo. Pide otro.",
    );
    v.page(
        StatusCode::NOT_FOUND,
        sign::message(&v.look, t("This link does not work", "Este enlace no funciona"), text),
    )
}

async fn invited(v: &Visit, code: &str) -> Result<Option<pages::Join>> {
    let (code, now) = (code.to_string(), v.now);
    let work = move |t: &Transaction| {
        let Some(i) = invite::look(t, &code, now)? else {
            return Ok(None);
        };
        let by = people::get(t, &i.by)?.map(|p| p.name).unwrap_or_default();
        Ok(Some(pages::Join { by, email: i.email }))
    };
    v.app.store.change(work).await
}

pub async fn join_page(v: Visit, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/join?code={}", web::encode(&q.code)));
    match invited(&v, &q.code).await? {
        Some(j) => v.ok(pages::join(&v.look, &q.code, &j, "", "", None)),
        None => Ok(gone(&v)),
    }
}

/// An address that only guesses at links runs into this before finding one; so does hashing.
async fn slowly(v: &Visit) -> Result<bool> {
    let (ip, now) = (v.ip, v.now);
    let may = v.app.store.change(move |t| tries::take_here(t, ip, now)).await?;
    if !may {
        refused(&v.place(), "too many links tried");
    }
    Ok(may)
}

pub async fn join(v: Visit, Form(f): Form<Sent>) -> Answered {
    let v = v.at(format!("/join?code={}", web::encode(&f.code)));
    let a = &v.app;
    let t = |en, es| v.look.lang.t(en, es);
    let Some(j) = invited(&v, &f.code).await? else {
        return Ok(gone(&v));
    };
    let again = |say| {
        Ok(v.page(
            StatusCode::FORBIDDEN,
            pages::join(&v.look, &f.code, &j, &f.name, &f.email, Some(say)),
        ))
    };
    if !v.good(&f) {
        return again(sorry(&v.look, Sorry::Stale));
    }
    if !slowly(&v).await? {
        return again(sorry(&v.look, Sorry::TooMany));
    }
    if !people::good_password(&f.password) {
        return again(t(
            "A password has 10 to 256 characters.",
            "Una contraseña tiene de 10 a 256 caracteres.",
        ));
    }
    if *f.password != *f.again {
        return again(t(
            "The two passwords are not the same.",
            "Las dos contraseñas no son iguales.",
        ));
    }
    let means_more = [&a.cfg.kept_names, &a.cfg.switching.always_key]
        .into_iter()
        .flatten()
        .any(|n| n.eq_ignore_ascii_case(&f.name));
    if means_more || a.rules.names(&f.name) {
        return again(t("That name is taken.", "Ese nombre ya está cogido."));
    }
    let Some(hash) = a.passwords.hash(f.password.clone()).await? else {
        return again(sorry(&v.look, Sorry::Busy));
    };
    let (act, code, name, email) = (v.act(), f.code.clone(), f.name.clone(), f.email.clone());
    let work = move |t: &Transaction| {
        let form = invite::Form {
            name: &name,
            email: Some(&email),
            password_hash: &hash,
        };
        let came = invite::accept(t, &code, form, &act.place, act.now)?;
        if let Some(to) = &came.confirm {
            act.mail_link(t, Purpose::ConfirmEmail, &came.id, to, std::slice::from_ref(to))?;
        }
        Ok(came)
    };
    let came = match a.store.change(work).await {
        Ok(c) => c,
        Err(e) => {
            return match e.downcast_ref::<No>() {
                Some(No::Link) => Ok(gone(&v)),
                Some(No::NameTaken) => again(t("That name is taken.", "Ese nombre ya está cogido.")),
                Some(No::BadName) => again(t(
                    "Small letters only, at least two; numbers if you like.",
                    "Solo letras minúsculas, al menos dos; números si quieres.",
                )),
                Some(No::BadEmail) => again(t("That is not an email address.", "Eso no es un correo.")),
                _ => Err(e.into()),
            };
        }
    };
    if came.waits {
        let title = t("Almost there", "Casi está");
        let text = t(
            "Your account is made and waits for a yes. Then you can sign in.",
            "Tu cuenta está creada y espera el visto bueno. Después podrás entrar.",
        );
        return v.ok(sign::message(&v.look, title, text));
    }
    v.ok(sign::joined(&v.look, &f.name))
}

pub async fn forgot_page(v: Visit) -> Answered {
    v.ok(pages::forgot(&v.look, false, None))
}

/// The same page and the same work whoever is asked about; the mail goes out later by itself.
pub async fn forgot(v: Visit, Form(f): Form<Sent>) -> Answered {
    let a = &v.app;
    if !v.good(&f) {
        return Ok(v.show(true, pages::forgot(&v.look, false, Some(sorry(&v.look, Sorry::Stale)))));
    }
    if slowly(&v).await? && a.cfg.mail.is_some() {
        let mut act = v.act();
        let work = move |t: &Transaction| {
            act.who = String::new();
            let whose = people::for_reset(t, &f.name)?;
            let code = whose.as_ref().map(|(id, _)| link::ask(t, id, act.now)).transpose()?;
            match (whose, code.flatten()) {
                (Some((id, to)), Some(code)) => {
                    let link = address(&act.app, Purpose::NewPassword, code.expose());
                    let who = people::get(t, &id)?.map(|p| p.name).unwrap_or_default();
                    act.mail_address(t, Purpose::NewPassword, &who, &link, &to)?;
                    act.who = id;
                    act.note(t, Kind::Ways, "asked for a new password")
                }
                // A line is written all the same: this must not be quicker.
                _ => act.note(t, Kind::Ways, "asked for a new password, nothing sent"),
            }
        };
        a.store.change(work).await?;
    }
    v.ok(pages::forgot(&v.look, true, None))
}

/// Neither used nor too old: only this once it did not work.
fn later(v: &Visit) -> Response {
    let t = |en, es| v.look.lang.t(en, es);
    let title = t("Try again in a while", "Prueba dentro de un rato");
    let page = sign::message(&v.look, title, sorry(&v.look, Sorry::TooMany));
    v.page(StatusCode::TOO_MANY_REQUESTS, page)
}

async fn works(v: &Visit, p: Purpose, code: &str) -> Result<bool> {
    let (code, now) = (code.to_string(), v.now);
    v.app
        .store
        .change(move |t| Ok(link::look(t, p, &code, now)?.is_some()))
        .await
}

pub async fn reset_page(v: Visit, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/reset?code={}", web::encode(&q.code)));
    if !works(&v, Purpose::NewPassword, &q.code).await? {
        return Ok(gone(&v));
    }
    v.ok(pages::reset(&v.look, &q.code, None))
}

pub async fn reset(v: Visit, Form(f): Form<Sent>) -> Answered {
    let v = v.at(format!("/reset?code={}", web::encode(&f.code)));
    let a = &v.app;
    let t = |en, es| v.look.lang.t(en, es);
    let again = |say| Ok(v.page(StatusCode::FORBIDDEN, pages::reset(&v.look, &f.code, Some(say))));
    if !v.good(&f) {
        return again(sorry(&v.look, Sorry::Stale));
    }
    if !slowly(&v).await? {
        return Ok(later(&v));
    }
    if !works(&v, Purpose::NewPassword, &f.code).await? {
        return Ok(gone(&v));
    }
    if !people::good_password(&f.password) || *f.password != *f.again {
        return again(t(
            "10 to 256 characters, twice the same.",
            "De 10 a 256 caracteres, dos veces igual.",
        ));
    }
    let Some(hash) = a.passwords.hash(f.password.clone()).await? else {
        return again(sorry(&v.look, Sorry::Busy));
    };
    let (act, code) = (v.act(), f.code.clone());
    let work = move |t: &Transaction| {
        let id = people::reset(t, &code, &hash, &act.place, act.now)?;
        act.warn(t, &id, Event::NewPassword)
    };
    match a.store.change(work).await {
        Err(e) if e.downcast_ref::<No>().is_some() => Ok(gone(&v)),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(to("/signin")),
    }
}

pub async fn confirm_page(v: Visit, q: Query<Asked>) -> Answered {
    confirm_ask(v, q, Purpose::ConfirmEmail).await
}

pub async fn confirm(v: Visit, f: Form<Sent>) -> Answered {
    confirmed(v, f, Purpose::ConfirmEmail).await
}

pub async fn confirm_backup_page(v: Visit, q: Query<Asked>) -> Answered {
    confirm_ask(v, q, Purpose::ConfirmBackup).await
}

pub async fn confirm_backup(v: Visit, f: Form<Sent>) -> Answered {
    confirmed(v, f, Purpose::ConfirmBackup).await
}

fn confirm_at(p: Purpose) -> &'static str {
    if p == Purpose::ConfirmBackup {
        "/confirm-backup"
    } else {
        "/confirm"
    }
}

async fn confirm_ask(v: Visit, Query(q): Query<Asked>, p: Purpose) -> Answered {
    let v = v.at(format!("{}?code={}", confirm_at(p), web::encode(&q.code)));
    let (code, now) = (q.code.clone(), v.now);
    let found = v.app.store.change(move |t| {
        let Some(l) = link::look(t, p, &code, now)? else {
            return Ok(None);
        };
        Ok(people::get(t, &l.about)?.map(|p| (p.name, l.data)))
    });
    match found.await? {
        Some((who, email)) => v.ok(pages::confirm(&v.look, confirm_at(p), &q.code, &who, &email)),
        None => Ok(gone(&v)),
    }
}

async fn confirmed(v: Visit, Form(f): Form<Sent>, p: Purpose) -> Answered {
    let v = v.at(format!("{}?code={}", confirm_at(p), web::encode(&f.code)));
    if !v.good(&f) {
        return Ok(to(&v.look.here));
    }
    let (place, now) = (v.place(), v.now);
    let work = move |t: &Transaction| match p {
        Purpose::ConfirmBackup => people::backup::confirm(t, &f.code, &place, now),
        _ => people::confirm_email(t, &f.code, &place, now),
    };
    match v.app.store.change(work).await {
        Err(e) if e.downcast_ref::<No>().is_some() => Ok(gone(&v)),
        Err(e) => Err(e.into()),
        Ok(_) => {
            let t = |en, es| v.look.lang.t(en, es);
            v.ok(sign::message(
                &v.look,
                t("Thank you", "Gracias"),
                t("Your email is confirmed.", "Tu correo está confirmado."),
            ))
        }
    }
}

/// The page, and the mail when its button is pressed. It says the same whether one was sent.
pub async fn lost_page(v: Visit) -> Answered {
    if v.session.is_none() {
        return Ok(to("/signin"));
    }
    v.ok(pages::lost(&v.look, false))
}

pub async fn lost(v: Visit, Form(f): Form<Sent>) -> Answered {
    let a = &v.app;
    let Some(s) = v.session.as_ref().filter(|_| v.good(&f)) else {
        return Ok(to("/lost"));
    };
    let owner = s.groups.owns(&a.cfg.owner_group);
    if slowly(&v).await? && a.cfg.mail.is_some() && !owner {
        let act = v.act();
        let work = move |t: &Transaction| {
            act.still(t)?;
            let to = people::backup::mailboxes(t, &act.who)?;
            if to.is_empty() {
                return Ok(());
            }
            // Whoever has only the mailbox must not get both factors out of it.
            if people::since_link(t, &act.who, act.now)?.is_some_and(|ago| ago < 7 * DAY) {
                return Ok(());
            }
            act.mail_link(t, Purpose::Recover, &act.who, "", &to)?;
            act.note(t, Kind::Ways, "asked for a link: lost phone or key")
        };
        a.store.change(work).await?;
    }
    v.ok(pages::lost(&v.look, true))
}

pub async fn recover_page(v: Visit, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/recover?code={}", web::encode(&q.code)));
    if !works(&v, Purpose::Recover, &q.code).await? {
        return Ok(gone(&v));
    }
    v.ok(pages::recover(&v.look, &q.code))
}

pub async fn recover(v: Visit, Form(f): Form<Sent>) -> Answered {
    let v = v.at(format!("/recover?code={}", web::encode(&f.code)));
    let a = &v.app;
    if !v.good(&f) {
        return Ok(to(&v.look.here));
    }
    if !slowly(&v).await? {
        return Ok(later(&v));
    }
    let act = v.act();
    let work = move |t: &Transaction| {
        let id = people::recover(t, &f.code, &act.place, act.now)?;
        act.warn(t, &id, Event::Recovered)
    };
    match a.store.change(work).await {
        Err(e) if e.downcast_ref::<No>().is_some() => Ok(gone(&v)),
        Err(e) => Err(e.into()),
        Ok(()) => {
            let t = |en, es| v.look.lang.t(en, es);
            v.ok(sign::message(
                &v.look,
                t("Done", "Hecho"),
                t(
                    "The lost phone or key no longer works. Sign in with your password, then set up a new one.",
                    "El teléfono o la llave que perdiste ya no sirve. Entra con tu contraseña y configura otro.",
                ),
            ))
        }
    }
}

/// `porter recover|password CONFIG NAME`, by root on the server: the only way for the owner's own
/// account, and how somebody listed in the configuration without a password gets the first one.
pub async fn print(app: &Shared, name: &str, purpose: Purpose) -> Result<String> {
    let (a, name, at) = (app.clone(), name.to_string(), now());
    let work = move |t: &Transaction| {
        let q = "SELECT id FROM people WHERE name = ?1 AND state = 'active'";
        let id: Option<String> = t.query_row(q, [&name], |r| r.get(0)).optional()?;
        let id = id.with_context(|| format!("no active account is called {name:?}"))?;
        note(
            t,
            at,
            &id,
            Kind::Ways,
            &format!("printed a link on the server: {purpose:?}"),
            "",
        )?;
        new_link(t, &a, purpose, &id, "", at)
    };
    app.store.change(work).await
}
