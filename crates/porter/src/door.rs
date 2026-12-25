// SPDX-License-Identifier: AGPL-3.0-or-later
//! nginx asks about every request: may they open this, and who are they?

use std::net::SocketAddr;

use ::inside::{PASS, Pass, seal_pass};
use anyhow::Result;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rules::Answer;
use signin::session;
use signin::session::Cookie;
use store::Transaction;
use web::encode;

use crate::answer::{Answered, no, to};
use crate::app::{Shared, now};
use crate::visitor;
use crate::visitor::SITE;

/// Host and path of the address nginx was asked for. Taken apart by hand: `Url` would tidy the path
/// (`..`, a backslash), and the rules must see what the site will see.
pub fn split(url: &str) -> Option<(String, &str)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = rest.split_at(rest.find('/')?);
    // A dot at the end is the same site to nginx and another name to the rules.
    if host.ends_with('.') {
        return None;
    }
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
    let good =
        !host.is_empty() && host.bytes().all(plain) && !path.chars().any(|c| c.is_control() || c.is_whitespace());
    good.then(|| (host.to_ascii_lowercase(), path))
}

/// For whoever watches the program: it answers, and its database does.
pub async fn health(State(a): State<Shared>) -> Answered {
    a.store.change(|t| Ok(t.query_row("SELECT 1", [], |_| Ok(()))?)).await?;
    Ok("ok".into_response())
}

/// nginx asks before every request to a site, as it asks Authelia: 200 with who it is, 401 with
/// where to sign in, 403. Whatever is unclear is a 403 or an error, never a 200.
pub async fn authz(State(a): State<Shared>, ConnectInfo(p): ConnectInfo<SocketAddr>, h: HeaderMap) -> Answered {
    let Some(ip) = visitor::address(p, &h, &a.cfg.proxies) else {
        return Ok(no());
    };
    let one = |n: &str| visitor::only(&h, n);
    let (Some(url), Some(method)) = (one("x-original-url"), one("x-original-method")) else {
        return Ok(no());
    };
    let Some((host, path)) = split(url) else {
        return Ok(no());
    };
    let cookies: Vec<String> = visitor::cookies(&h, SITE).map(String::from).collect();
    let session = if cookies.is_empty() {
        None
    } else {
        let now = now();
        let work = move |t: &Transaction| {
            for c in &cookies {
                if let Some(s) = session::find(t, Cookie::Site(c), now)? {
                    return Ok(people::get(t, &s.person)?.map(|p| (s, p)));
                }
            }
            Ok(None)
        };
        a.store.change(work).await?
    };
    let answer = a.may(session.as_ref().map(|s| &s.0), &host, path, method, ip);
    let mut r = match answer {
        Answer::Open => StatusCode::OK.into_response(),
        Answer::Refuse => no(),
        Answer::SignIn | Answer::SecondFactor => {
            let place = format!("{}/?rd={}", a.cfg.origin, encode(url));
            let mut r = to(&place);
            *r.status_mut() = StatusCode::UNAUTHORIZED;
            r
        }
    };
    if let (Answer::Open, Some((s, p))) = (answer, session) {
        tell_who(&mut r, &p)?;
        // A helper has a list by name of its own.
        if let Some(key) = a.pass_key.as_ref().filter(|_| !a.mistaken(&p.name, p.configured)) {
            let pass = Pass {
                user: p.name,
                factors: if s.second_at.is_some() { 2 } else { 1 },
            };
            let pass = seal_pass(key, &host, &pass, now());
            r.headers_mut().insert(PASS, HeaderValue::from_bytes(pass.as_bytes())?);
        }
    }
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

/// For nginx to pass on: who the app has before it.
pub fn tell_who(r: &mut Response, p: &people::Person) -> Result<()> {
    for (k, v) in [
        ("remote-user", &p.name[..]),
        ("remote-name", p.shown()),
        ("remote-groups", &p.groups.told_to_apps().join(",")),
        ("remote-email", p.sure_email().unwrap_or_default()),
    ] {
        r.headers_mut().insert(k, HeaderValue::from_bytes(v.as_bytes())?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn taken_as_it_was_sent() {
        for (url, host, path) in [
            ("https://A.example.org/x/../y?a=/", "a.example.org", "/x/../y?a=/"),
            ("https://a.example.org/\\x//", "a.example.org", "/\\x//"),
        ] {
            assert_eq!(split(url), Some((host.to_string(), path)));
        }
        for no in [
            "http://a.org/",
            "https://a.org",
            "https:///x",
            "https://a@b.org/",
            "https://a.org:1/",
            "https://a.org/ x",
        ] {
            assert_eq!(split(no), None, "{no}");
        }
    }
}
