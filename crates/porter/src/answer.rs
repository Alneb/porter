// SPDX-License-Identifier: AGPL-3.0-or-later
//! What goes back: pages with their headers, cookies, JSON, and errors that say nothing.

use anyhow::Result;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use signin::key;
use web::sign;
use web::{Look, encode};

use crate::act::Ended;
use crate::visitor::{MAIN, SITE};

/// Something of ours broke. The visitor is told that and no more.
pub struct Broke(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for Broke {
    fn from(e: E) -> Self {
        Broke(e.into())
    }
}

impl IntoResponse for Broke {
    fn into_response(self) -> Response {
        if self.0.is::<Ended>() {
            return to("/signin");
        }
        tracing::error!("{:#}", self.0);
        let m = sign::message(
            &Look::default(),
            "Something broke · Algo ha fallado",
            "It is not your fault. Try again in a moment. · No es culpa tuya. Prueba otra vez en un momento.",
        );
        let mut r = finish(m.into_response(), "");
        *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        r
    }
}

pub type Answered = Result<Response, Broke>;

/// Headers of every page. The sites are allowed as targets of a form because signing in ends there.
pub fn finish(mut r: Response, domain: &str) -> Response {
    let sites = if domain.is_empty() {
        String::new()
    } else {
        format!(" https://{domain} https://*.{domain}")
    };
    let csp = format!(
        "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; \
         form-action 'self'{sites}; frame-ancestors 'none'; base-uri 'none'"
    );
    let h = r.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    for (k, v) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        // Not `no-referrer`: with that, browsers send `Origin: null` with our own forms.
        ("referrer-policy", "same-origin"),
        ("cross-origin-opener-policy", "same-origin"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    r
}

pub fn asset(kind: &'static str, body: &'static [u8]) -> Response {
    let h = [
        ("content-type", kind),
        ("cache-control", "public, max-age=300"),
        ("x-content-type-options", "nosniff"),
    ];
    (h, body).into_response()
}

pub fn to(place: &str) -> Response {
    let mut r = StatusCode::SEE_OTHER.into_response();
    let v = HeaderValue::from_str(place).unwrap_or(HeaderValue::from_static("/"));
    r.headers_mut().insert(header::LOCATION, v);
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `lasts`: seconds; none: until the browser closes.
pub fn put(r: &mut Response, name: &str, value: &str, domain: Option<&str>, lasts: Option<i64>) {
    let mut c = format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax");
    if let Some(d) = domain {
        c.push_str(&format!("; Domain={d}"));
    }
    if let Some(s) = lasts {
        c.push_str(&format!("; Max-Age={s}"));
    }
    if let Ok(v) = HeaderValue::from_str(&c) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
}

pub fn forget_cookies(r: &mut Response, domain: &str) {
    put(r, MAIN, "", None, Some(0));
    put(r, SITE, "", Some(domain), Some(0));
}

/// Signs in first, then goes on to `rd`.
pub fn to_signin(rd: &str) -> Response {
    to(&format!("/signin?rd={}", encode(rd)))
}

pub fn json(ask: key::Ask) -> Response {
    let body = serde_json::json!({"id": ask.id, "options": ask.options}).to_string();
    let h = [("content-type", "application/json"), ("cache-control", "no-store")];
    (h, body).into_response()
}

pub fn no() -> Response {
    StatusCode::FORBIDDEN.into_response()
}
