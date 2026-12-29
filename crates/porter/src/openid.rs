// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signing in to apps. The app's request is sealed into the address of our page, so nothing is stored
//! for strangers; the person picks an account; the app gets a code for exactly that one (25).

use std::collections::HashMap;

use anyhow::{Context, Result};
use axum::extract::{Form, Query, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oidc::{Bad, Client, Issuer, Key, Prompt, Proved, Request};
use serde_json::Value;
use signin::key;
use signin::session::{self, Cookies, Session};
use store::Transaction;
use web::choose::{self, Choice, Needs};
use web::sign::{self, Asks, Sorry};

use crate::accounts::{Other, all_accounts};
use crate::answer::{Answered, json, no, to, to_signin};
use crate::app::{App, Shared, now};
use crate::config::{AlwaysBoth, Openid};
use crate::enter::{code_right, has, pin_right};
use crate::visitor::{Asked, Sent, Visit};

const PLACE: &str = "oidc:request";
/// How long the page may stay open.
const OPEN: i64 = 600;

pub struct Apps {
    pub key: Key,
    pub clients: Vec<Client>,
    /// Of those that run in the browser and talk to us from there.
    origins: Vec<String>,
}

impl Apps {
    /// `always`: the apps that ask for both factors whatever else is said.
    pub fn new(c: &Openid, always: &[AlwaysBoth]) -> Result<Self> {
        let pem = zeroize::Zeroizing::new(std::fs::read_to_string(&c.key_file).context("reading the signing key")?);
        let mut clients = c.clients.clone();
        for c in &mut clients {
            if let Some(f) = &c.secret_hash_file {
                let text = std::fs::read_to_string(f).with_context(|| format!("the secret of {}", c.id))?;
                let mut hash = [0; 32];
                hex::decode_to_slice(text.trim(), &mut hash).with_context(|| format!("the secret of {}", c.id))?;
                c.secret_hash = Some(hash);
            }
            c.always_both = always.iter().any(|b| b.clients.contains(&c.id));
            c.check()?;
            if let Some(u) = &c.logout {
                jellyfin::call::Neighbour::new("logout", u)?;
            }
        }
        let open = clients
            .iter()
            .filter(|c| c.auth == oidc::Auth::None)
            .flat_map(|c| &c.redirects);
        let origins = open
            .filter_map(|r| url::Url::parse(r).ok())
            .map(|u| u.origin().ascii_serialization());
        Ok(Apps {
            key: Key::read(&pem)?,
            origins: origins.collect(),
            clients,
        })
    }
}

fn seal(a: &App, r: &Request) -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(a.seal.close(&serde_json::to_vec(r)?, PLACE)?))
}

struct Wish {
    r: Request,
    client: Client,
    sealed: String,
}

/// The app's request back from the page. None: not ours, too old, or the app is gone.
fn wish(a: &App, sealed: &str, now: i64) -> Option<Wish> {
    let plain = a.seal.open(&URL_SAFE_NO_PAD.decode(sealed).ok()?, PLACE).ok()?;
    let r: Request = serde_json::from_slice(&plain).ok()?;
    let client = a.openid.as_ref()?.clients.iter().find(|c| c.id == r.client)?.clone();
    (r.at <= now && now - r.at < OPEN).then(|| Wish {
        r,
        client,
        sealed: sealed.into(),
    })
}

/// The name of the app that an address of our own page is about.
pub fn app_of(a: &App, rd: &str, now: i64) -> Option<String> {
    let sealed = rd.strip_prefix(&a.cfg.origin)?.strip_prefix("/app?ask=")?;
    Some(wish(a, sealed, now)?.client.name)
}

fn too_old(v: &Visit) -> Response {
    let t = |en, es| v.look.lang.t(en, es);
    let text = t(
        "Go back to the app and sign in from there again.",
        "Vuelve a la app y entra otra vez desde allí.",
    );
    v.page(
        StatusCode::BAD_REQUEST,
        sign::message(&v.look, t("This page is too old", "Esta página ya no sirve"), text),
    )
}

fn needs(w: &Wish, o: &Other, code: bool, key: bool) -> Needs {
    let Some(both) = w.client.may(&o.session.groups) else {
        return Needs::Never;
    };
    if w.r.too_old(o.session.proved_at()) {
        return Needs::SignIn;
    }
    match o.account.asks {
        Asks::Key if !o.account.in_use => Needs::Key,
        // Stronger than a PIN, so it does for that too.
        _ if both && o.session.second_at.is_none() => Needs::Second { code, key },
        Asks::Pin if !o.account.in_use => Needs::Pin,
        _ => Needs::Nothing,
    }
}

async fn choices(v: &Visit, w: &Wish) -> Result<Vec<(Choice, Other)>> {
    let last = match v.main.clone() {
        None => None,
        Some(m) => {
            let app = w.client.id.clone();
            v.app.store.change(move |t| session::last_for(t, &m, &app)).await?
        }
    };
    let mut all = Vec::new();
    for o in all_accounts(v).await? {
        let (code, keys) = has(&v.app, &o.session.person).await?;
        let c = Choice {
            id: o.account.id.clone(),
            name: o.account.name.clone(),
            last: last.as_ref() == Some(&o.session.person),
            in_use: o.account.in_use,
            needs: needs(w, &o, code, !keys.is_empty()),
        };
        all.push((c, o));
    }
    // The hinted one, then last time's; those that may not at the end.
    all.sort_by_key(|(c, _)| {
        (
            c.needs == Needs::Never,
            w.r.hint.is_empty() || c.name != w.r.hint,
            !c.last,
        )
    });
    Ok(all)
}

/// Makes the code, in one transaction with the proof just given and with a last look at the session.
async fn go(v: &Visit, w: &Wish, s: &Session, proof: Option<Given>) -> Answered {
    let Some(main) = v.main.clone() else {
        return Ok(to("/signin"));
    };
    let (r, client, id, place, now) = (w.r.clone(), w.client.clone(), s.id.clone(), v.place(), v.now);
    let done = v.app.store.change(move |t: &Transaction| {
        let raised = match &proof {
            Some(Given::Key(a, person)) if !key::used(t, person, a, now)? => return Ok(None),
            Some(_) => session::raise_one(t, &main, &id, now)?,
            None => None,
        };
        let main = raised.as_ref().map_or(&main[..], |c| c.main.expose());
        let Some(s) = session::accounts(t, main, now)?.into_iter().find(|s| s.id == id) else {
            return Ok(None);
        };
        if client.may(&s.groups).is_none_or(|both| both && s.second_at.is_none()) {
            return Ok(None);
        }
        session::took_for(t, main, &client.id, &s.person)?;
        let code = oidc::grant(
            t,
            &r,
            &s.person,
            &Proved {
                at: s.proved_at(),
                both: s.second_at.is_some(),
            },
            &place,
            now,
        )?;
        Ok(Some((code, raised)))
    });
    let Some((code, raised)) = done.await? else {
        return Ok(too_old(v));
    };
    let place = w.r.code(code.expose(), &v.app.cfg.origin);
    Ok(leave(v, w, &place, raised.as_ref()))
}

fn leave(v: &Visit, w: &Wish, place: &str, new: Option<&Cookies>) -> Response {
    // An app's own address, or one that leads to it: browsers do not go there straight from a form.
    let mut r = if w.client.hands_on || !place.starts_with("https://") {
        let mut r = v.page(StatusCode::OK, choose::onward(&v.look, &w.client.name, place));
        if let Ok(to) = HeaderValue::from_str(&format!("0;url={place}")) {
            r.headers_mut().insert("refresh", to);
        }
        r
    } else {
        to(place)
    };
    // The code is in the address: nobody after us hears where they came from.
    r.headers_mut()
        .insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if let Some(c) = new {
        v.cookies(&mut r, c);
    }
    r
}

enum Given {
    Code,
    Key(key::Answer, String),
}

/// The same with a form: the standard allows both.
pub async fn authorization_form(v: Visit, q: String) -> Answered {
    authorization(v, RawQuery(Some(q))).await
}

/// Where apps send people.
pub async fn authorization(v: Visit, RawQuery(q): RawQuery) -> Answered {
    let v = v.at("/");
    let a = &v.app;
    let Some(o) = &a.openid else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let r = match Request::read(&o.clients, &q.unwrap_or_default(), &a.cfg.origin, v.now) {
        Ok(r) => r,
        Err(Bad::There(place)) => return Ok(to(&place)),
        Err(Bad::Here(why)) => {
            tracing::warn!(ip = %v.ip, why, "an app's request was refused");
            let t = |en, es| v.look.lang.t(en, es);
            let text = t(
                "The app asked in a way that is not set up here.",
                "La app ha pedido el acceso de una forma que aquí no está configurada.",
            );
            return Ok(v.page(
                StatusCode::BAD_REQUEST,
                sign::message(
                    &v.look,
                    t("This app cannot sign you in", "Esta app no puede darte acceso"),
                    text,
                ),
            ));
        }
    };
    let sealed = seal(a, &r)?;
    if r.prompt != Prompt::None {
        return Ok(to(&format!("/app?ask={sealed}")));
    }
    // Shows nothing: the account the app already had here, or an error.
    let Some(w) = wish(a, &sealed, v.now) else {
        return Ok(too_old(&v));
    };
    let all = choices(&v, &w).await?;
    let one = if all.len() == 1 {
        all.first()
    } else {
        all.iter().find(|(c, _)| c.last)
    };
    match one {
        Some((c, o)) if c.needs == Needs::Nothing => go(&v, &w, &o.session, None).await,
        Some((c, _)) if c.needs == Needs::Never => Ok(to(&r.error("access_denied", &a.cfg.origin))),
        Some(_) => Ok(to(&r.error("login_required", &a.cfg.origin))),
        None if all.is_empty() => Ok(to(&r.error("login_required", &a.cfg.origin))),
        None => Ok(to(&r.error("account_selection_required", &a.cfg.origin))),
    }
}

fn sign_in(v: &Visit, w: &Wish) -> Response {
    let back = format!("{}/app?ask={}", v.app.cfg.origin, w.sealed);
    to_signin(&back)
}

pub async fn page(v: Visit, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/app?ask={}", web::encode(&q.ask)));
    let a = &v.app;
    let Some(w) = wish(a, &q.ask, v.now) else {
        return Ok(too_old(&v));
    };
    let all = choices(&v, &w).await?;
    match &all[..] {
        [] => Ok(sign_in(&v, &w)),
        // Nothing to choose.
        [(c, o)] if c.needs != Needs::Never && w.r.prompt != Prompt::Select && q.choose.is_empty() => {
            ask(&v, &w, c, o, None).await
        }
        _ => {
            let all: Vec<Choice> = all.into_iter().map(|(c, _)| c).collect();
            v.ok(choose::choose(&v.look, &w.client.name, &w.sealed, &all))
        }
    }
}

/// Goes on with this account, or asks what it still needs.
async fn ask(v: &Visit, w: &Wish, c: &Choice, o: &Other, say: Option<Sorry>) -> Answered {
    match c.needs {
        Needs::Never => Ok(no()),
        Needs::SignIn => Ok(sign_in(v, w)),
        Needs::Nothing => go(v, w, &o.session, None).await,
        _ => Ok(v.show(say.is_some(), choose::prove(&v.look, &w.client.name, &w.sealed, c, say))),
    }
}

/// The request and the account a form names. The account must be one this browser holds.
async fn chosen(v: &Visit, sealed: &str, id: &str) -> Result<Option<(Wish, Choice, Other)>> {
    let Some(w) = wish(&v.app, sealed, v.now) else {
        return Ok(None);
    };
    let found = choices(v, &w).await?.into_iter().find(|(c, _)| c.id == id);
    Ok(found.map(|(c, o)| (w, c, o)))
}

pub async fn choice(v: Visit, Form(mut f): Form<Sent>) -> Answered {
    let v = v.at("/");
    let a = &v.app;
    if !v.good(&f) {
        return Ok(too_old(&v));
    }
    let Some((w, c, o)) = chosen(&v, &f.rd, &f.id).await? else {
        return Ok(too_old(&v));
    };
    let (person, place, now) = (o.session.person.clone(), v.place(), v.now);
    match c.needs {
        Needs::Pin if !f.pin.is_empty() => {
            if let Err(say) = pin_right(a, &person, o.pin.clone(), std::mem::take(&mut f.pin), &place).await? {
                return ask(&v, &w, &c, &o, Some(say)).await;
            }
            go(&v, &w, &o.session, None).await
        }
        Needs::Second { code: true, .. } if !f.code.is_empty() => {
            let app = a.clone();
            let right = a
                .store
                .change(move |t| code_right(&app, t, &person, &f.code, &place, now))
                .await?;
            match right {
                Ok(()) => go(&v, &w, &o.session, Some(Given::Code)).await,
                Err(say) => ask(&v, &w, &c, &o, Some(say)).await,
            }
        }
        _ => ask(&v, &w, &c, &o, None).await,
    }
}

fn by_key(n: Needs) -> bool {
    matches!(n, Needs::Key | Needs::Second { key: true, .. })
}

pub async fn key_ask(v: Visit, Query(q): Query<Asked>, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/");
    let a = &v.app;
    let found = if v.good(&f) {
        chosen(&v, &f.rd, &q.id).await?
    } else {
        None
    };
    let Some((_, _, o)) = found.filter(|(_, c, _)| by_key(c.needs)) else {
        return Ok(no());
    };
    let (_, keys) = has(a, &o.session.person).await?;
    Ok(json(a.keys.ask_second(&v.browser, &o.session.person, &keys, v.now)?))
}

pub async fn key_answer(v: Visit, Query(q): Query<Asked>, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/");
    let a = &v.app;
    let found = if v.good(&f) {
        chosen(&v, &f.rd, &q.id).await?
    } else {
        None
    };
    let Some((w, c, o)) = found.filter(|(_, c, _)| by_key(c.needs)) else {
        return Ok(too_old(&v));
    };
    match a
        .keys
        .answer_second(&f.prompt, &v.browser, &o.session.person, &f.answer, v.now)
    {
        Ok(answer) => go(&v, &w, &o.session, Some(Given::Key(answer, o.session.person.clone()))).await,
        Err(e) => {
            crate::enter::key_failed(&v, &e).await?;
            ask(&v, &w, &c, &o, Some(Sorry::Key)).await
        }
    }
}

pub async fn cancel(v: Visit, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/");
    let a = &v.app;
    match wish(a, &f.rd, v.now).filter(|_| v.good(&f)) {
        Some(w) => Ok(leave(&v, &w, &w.r.error("access_denied", &a.cfg.origin), None)),
        None => Ok(too_old(&v)),
    }
}

// ---- What the apps themselves ask, not browsers with a person ----

/// Only the pages of apps that run in the browser may read an answer from there.
fn finish(a: &App, h: &HeaderMap, mut r: Response) -> Response {
    let out = r.headers_mut();
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    out.insert(header::VARY, HeaderValue::from_static("Origin"));
    let from = h.get("origin").and_then(|o| o.to_str().ok());
    let known = a
        .openid
        .as_ref()
        .is_some_and(|o| from.is_some_and(|f| o.origins.iter().any(|x| x == f)));
    if let (true, Some(from)) = (known, h.get("origin")) {
        out.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, from.clone());
        out.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("authorization, content-type"),
        );
        out.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST"),
        );
    }
    r
}

fn body(status: StatusCode, v: &Value) -> Response {
    (status, [("content-type", "application/json")], v.to_string()).into_response()
}

pub async fn preflight(State(a): State<Shared>, h: HeaderMap) -> Response {
    finish(&a, &h, StatusCode::NO_CONTENT.into_response())
}

/// `Basic`, with name and secret written as in a form (RFC 6749, 2.3.1). `Err`: there, but unreadable.
fn basic(h: &HeaderMap) -> Result<Option<(String, String)>, ()> {
    let Some(v) = h.get("authorization") else {
        return Ok(None);
    };
    let (kind, value) = v.to_str().ok().and_then(|v| v.split_once(' ')).ok_or(())?;
    if !kind.eq_ignore_ascii_case("basic") {
        return Err(());
    }
    let text = String::from_utf8(STANDARD.decode(value.trim()).map_err(|_| ())?).map_err(|_| ())?;
    let (name, secret) = text.split_once(':').ok_or(())?;
    let plain = |s: &str| {
        let whole = format!("x={}", s.replace('&', "%26"));
        url::form_urlencoded::parse(whole.as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    };
    Ok(Some((plain(name), plain(secret))))
}

fn caller(a: &App, h: &HeaderMap, text: &str) -> Option<(Client, HashMap<String, String>)> {
    let form = oidc::once(text)?;
    let sent = basic(h).ok()?;
    let sent = sent.as_ref().map(|(n, s)| (&n[..], &s[..]));
    Some((oidc::who(&a.openid.as_ref()?.clients, sent, &form)?.clone(), form))
}

/// The app a refused request says it is, for the log: only a name from the configuration, never what was typed.
fn claimed(a: &App, h: &HeaderMap, text: &str) -> Option<String> {
    let name = match basic(h) {
        Ok(Some((name, _))) => name,
        _ => oidc::once(text)?.remove("client_id")?,
    };
    let known = a.openid.as_ref()?.clients.iter().find(|c| c.id == name)?;
    Some(known.id.clone())
}

fn unknown(a: &App, h: &HeaderMap) -> Response {
    let mut r = body(
        StatusCode::UNAUTHORIZED,
        &serde_json::json!({"error": "invalid_client"}),
    );
    r.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic"));
    finish(a, h, r)
}

pub async fn token(State(a): State<Shared>, h: HeaderMap, text: String) -> Answered {
    let Some((client, form)) = caller(&a, &h, &text) else {
        match claimed(&a, &h, &text) {
            Some(app) => {
                tracing::warn!(%app, "an app's token request was refused: wrong secret, or not sent the way it is registered")
            }
            None => tracing::warn!("an app's token request was refused: no app of that name"),
        }
        return Ok(unknown(&a, &h));
    };
    let (app, now) = (a.clone(), now());
    let given = a.store.change(move |t| {
        let o = app.openid.as_ref().context("no apps")?;
        let i = Issuer {
            key: &o.key,
            url: &app.cfg.origin,
        };
        oidc::token(t, &i, &client, &form, now)
    });
    Ok(finish(
        &a,
        &h,
        match given.await? {
            Ok(v) => body(StatusCode::OK, &v),
            Err(why) => body(StatusCode::BAD_REQUEST, &serde_json::json!({"error": why})),
        },
    ))
}

pub async fn revocation(State(a): State<Shared>, h: HeaderMap, text: String) -> Answered {
    let Some((client, form)) = caller(&a, &h, &text) else {
        return Ok(unknown(&a, &h));
    };
    let token = form.get("token").cloned().unwrap_or_default();
    a.store.change(move |t| oidc::revoke(t, &client, &token)).await?;
    Ok(finish(&a, &h, StatusCode::OK.into_response()))
}

pub async fn userinfo(State(a): State<Shared>, h: HeaderMap) -> Answered {
    let sent = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '));
    let access = sent
        .filter(|(k, _)| k.eq_ignore_ascii_case("bearer"))
        .map(|(_, v)| v.trim().to_string());
    let (app, now) = (a.clone(), now());
    let work = move |t: &Transaction| match (&app.openid, access) {
        (Some(o), Some(access)) => oidc::userinfo(t, &o.clients, &access, now),
        _ => Ok(None),
    };
    let r = match a.store.change(work).await? {
        Some(v) => body(StatusCode::OK, &v),
        None => {
            let mut r = StatusCode::UNAUTHORIZED.into_response();
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer error=\"invalid_token\""),
            );
            r
        }
    };
    Ok(finish(&a, &h, r))
}

/// Public, and the same for everybody.
fn open(v: &Value) -> Response {
    let mut r = body(StatusCode::OK, v);
    r.headers_mut()
        .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    r
}

pub async fn discovery(State(a): State<Shared>) -> Response {
    match a.openid {
        Some(_) => open(&oidc::discovery(&a.cfg.origin)),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn jwks(State(a): State<Shared>) -> Response {
    match &a.openid {
        Some(o) => open(&o.key.public()),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_secrets_as_apps_send_them() {
        let with = |v: String| {
            let mut h = HeaderMap::new();
            h.insert("authorization", v.parse().unwrap());
            basic(&h)
        };
        let b = |s: &str| with(format!("Basic {}", STANDARD.encode(s)));
        assert_eq!(b("photos:a%2Bb%3A"), Ok(Some(("photos".into(), "a+b:".into()))));
        assert_eq!(b("photos:a&b=c"), Ok(Some(("photos".into(), "a&b=c".into()))));
        assert!(b("photos").is_err() && with("Bearer x".into()).is_err());
        assert_eq!(basic(&HeaderMap::new()), Ok(None));
    }
}
