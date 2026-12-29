// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signing in from inside an app: the calls of Authelia's own web page that such apps use (as of
//! 4.39.28), under the same limits and rules as porter's forms (docs/APPS.md).
//!
//! There is no form token here. A page of another site cannot make these requests: their body has to be
//! JSON, for which a browser asks us first, and gets no yes. What says it comes from elsewhere is refused.

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use signin::key;
use signin::session::{self, Cookies};
use store::{Kind, Transaction, note};
use web::sign::Sorry;
use zeroize::Zeroizing;

use crate::answer::{Answered, Broke};
use crate::app::Shared;
use crate::visitor::Visit;
use crate::visitor::{self, KNOWN, KNOWN_FOR, PROMPT};
use crate::{answer, enter};

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Body {
    username: String,
    password: Zeroizing<String>,
    keep_me_logged_in: bool,
    #[serde(rename = "targetURL")]
    target: String,
    token: String,
    /// What a key said.
    response: Value,
}

fn answer(v: &Visit, status: StatusCode, body: &Value) -> Response {
    let mut r = Response::new(body.to_string().into());
    *r.status_mut() = status;
    let json = axum::http::HeaderValue::from_static("application/json; charset=utf-8");
    let never = axum::http::HeaderValue::from_static("no-store");
    r.headers_mut().insert(header::CONTENT_TYPE, json);
    r.headers_mut().insert(header::CACHE_CONTROL, never);
    v.keep_browser(&mut r);
    r
}

fn ok(v: &Visit, data: Value) -> Answered {
    Ok(answer(v, StatusCode::OK, &json!({"status": "OK", "data": data})))
}

fn sorry(v: &Visit, s: Sorry) -> Answered {
    let (status, say) = match s {
        // Apps know only "wait" for these.
        Sorry::TooMany | Sorry::Busy => (StatusCode::TOO_MANY_REQUESTS, "Too many tries. Wait a little."),
        Sorry::Waits => (StatusCode::UNAUTHORIZED, "This account still waits to be let in."),
        _ => (
            StatusCode::UNAUTHORIZED,
            "Authentication failed. Check your credentials.",
        ),
    };
    Ok(answer(v, status, &json!({"status": "KO", "message": say})))
}

fn refused(v: &Visit) -> Response {
    let no = json!({"status": "KO", "message": "Not from here."});
    answer(v, StatusCode::FORBIDDEN, &no)
}

/// What an app sends: JSON, and not from a page elsewhere.
pub struct Call(Visit, Body);

impl FromRequest<Shared> for Call {
    type Rejection = Response;

    async fn from_request(r: Request, a: &Shared) -> Result<Self, Response> {
        let (mut parts, body) = r.into_parts();
        let v = Visit::from_request_parts(&mut parts, a)
            .await
            .map_err(Broke::into_response)?;
        let h = parts.headers.clone();
        let body = Bytes::from_request(Request::from_parts(parts, body), a).await;
        let body = body.map_err(IntoResponse::into_response)?;
        match read(&v, &h, &body) {
            Some(b) => Ok(Call(v, b)),
            None => Err(refused(&v)),
        }
    }
}

/// `None`: not for us, whatever it says.
fn read(v: &Visit, h: &HeaderMap, body: &Bytes) -> Option<Body> {
    let kind = h.get(header::CONTENT_TYPE)?.to_str().ok()?;
    let json = kind.split(';').next()?.trim().eq_ignore_ascii_case("application/json");
    if !json || !visitor::from_an_app(h, &v.app.cfg.origin) {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// A proof was right. `redirect` only if this sign-in now opens where they want to go; without it, an
/// app asks for the second factor.
async fn done(v: &Visit, c: &Cookies, target: &str) -> Answered {
    let s = v.session_of(c).await?;
    let wanted = v.app.cfg.target(target).map(String::from);
    let body = match wanted {
        Some(u) if v.app.onward(&s, &u, v.ip) == u => json!({"status": "OK", "data": {"redirect": u}}),
        _ => json!({"status": "OK"}),
    };
    let mut r = answer(v, StatusCode::OK, &body);
    v.cookies(&mut r, c);
    Ok(r)
}

pub async fn state(v: Visit) -> Answered {
    let s = v.session.as_ref();
    let level = s.map_or(0, |s| if s.second_at.is_some() { 2 } else { 1 });
    let name = s.map_or("", |s| &s.name[..]);
    // Every way in here either had the password or counts as both.
    ok(
        &v,
        json!({"username": name, "authentication_level": level, "factor_knowledge": s.is_some()}),
    )
}

pub async fn ways(v: Visit) -> Answered {
    ok(&v, json!({"available_methods": ["totp", "webauthn"]}))
}

pub async fn person(v: Visit, h: HeaderMap) -> Answered {
    let a = &v.app;
    let (true, Some(s)) = (visitor::from_an_app(&h, &a.cfg.origin), v.session.clone()) else {
        return Ok(refused(&v));
    };
    let (_, keys) = enter::has(a, &s.person).await?;
    // These apps ask for six digits.
    let code = enter::has_app(a, &s.person).await?;
    let first = if keys.is_empty() { "totp" } else { "webauthn" };
    ok(
        &v,
        json!({
            "display_name": s.name, "method": first,
            "has_webauthn": !keys.is_empty(), "has_totp": code, "has_duo": false,
        }),
    )
}

pub async fn password(Call(v, b): Call) -> Answered {
    match enter::by_password(&v, b.username.trim(), b.password, b.keep_me_logged_in).await? {
        Err(s) => sorry(&v, s),
        Ok((c, browser)) => {
            let mut r = done(&v, &c, &b.target).await?;
            answer::put(&mut r, KNOWN, browser.expose(), None, Some(KNOWN_FOR));
            Ok(r)
        }
    }
}

/// These calls have no place for the prompt's name, so a cookie carries it. It is worth nothing without
/// the browser's own cookie, and works once.
fn prompt(v: &Visit, ask: key::Ask) -> Answered {
    let mut r = ok(v, ask.options)?;
    answer::put(&mut r, PROMPT, &ask.id, None, Some(600));
    Ok(r)
}

pub async fn passkey_ask(v: Visit, h: HeaderMap) -> Answered {
    let a = &v.app;
    if !visitor::from_an_app(&h, &a.cfg.origin) {
        return Ok(refused(&v));
    }
    let ask = a.keys.ask_alone(&v.browser, v.now)?;
    prompt(&v, ask)
}

pub async fn passkey(h: HeaderMap, Call(v, b): Call) -> Answered {
    let id = visitor::cookie(&h, PROMPT).unwrap_or_default();
    match enter::by_key(&v, &id, &b.response.to_string(), b.keep_me_logged_in).await? {
        Some(c) => done(&v, &c, &b.target).await,
        None => sorry(&v, Sorry::Key),
    }
}

pub async fn key_ask(v: Visit, h: HeaderMap) -> Answered {
    let a = &v.app;
    let (true, Some(s)) = (visitor::from_an_app(&h, &a.cfg.origin), v.session.clone()) else {
        return Ok(refused(&v));
    };
    let (_, keys) = enter::has(a, &s.person).await?;
    if keys.is_empty() {
        return sorry(&v, Sorry::Key);
    }
    let ask = a.keys.ask_second(&v.browser, &s.person, &keys, v.now)?;
    prompt(&v, ask)
}

/// As the page's: the cookies last until the session ends, which is soon for one that is not kept.
async fn second(v: &Visit, got: Result<Option<Cookies>, Sorry>, target: &str) -> Answered {
    match got {
        Ok(Some(c)) => done(v, &c, target).await,
        Ok(None) => sorry(v, Sorry::Stale),
        Err(s) => sorry(v, s),
    }
}

pub async fn key(h: HeaderMap, Call(v, b): Call) -> Answered {
    let id = visitor::cookie(&h, PROMPT).unwrap_or_default();
    let got = enter::second_by_key(&v, &id, &b.response.to_string()).await?;
    second(&v, got, &b.target).await
}

pub async fn code(Call(v, b): Call) -> Answered {
    let got = enter::second_by_code(&v, b.token).await?;
    second(&v, got, &b.target).await
}

pub async fn logout(Call(v, _): Call) -> Answered {
    let a = &v.app;
    if let (Some(main), Some(s)) = (v.main.clone(), v.session.clone()) {
        let (now, place) = (v.now, v.place());
        let work = move |t: &Transaction| {
            note(t, now, &s.person, Kind::SignIn, "signed out", &place)?;
            session::end_browser(t, &main)
        };
        a.store.change(work).await?;
    }
    let mut r = ok(&v, json!({"safeTargetURL": false}))?;
    answer::forget_cookies(&mut r, &a.cfg.domain);
    Ok(r)
}
