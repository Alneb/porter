// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a request says about its visitor: address, cookies, language, and whether a form is ours.

use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use maud::Markup;
use serde::Deserialize;
use sha2::Sha256;
use signin::session;
use signin::session::{Cookie, Cookies, Session};
use store::{Secret, Transaction};
use subtle::ConstantTimeEq;
use web::sign;
use web::sign::Sorry;
use web::{Lang, Look, Theme};
use zeroize::Zeroizing;

use crate::answer::{Answered, Broke, finish, put, to};
use crate::app::{Shared, now};

/// Only porter's own address ever gets the `__Host-` ones; no other site can set them either.
pub const MAIN: &str = "__Host-porter";
/// All sites get this one.
pub const SITE: &str = "__Secure-porter-site";
/// A browser, signed in or not: ties prompts and forms to it.
pub const FORM: &str = "__Host-porter-form";
/// A browser that has signed in to an account before (7).
pub const KNOWN: &str = "__Host-porter-known";
pub const KNOWN_FOR: i64 = 180 * store::DAY;
/// The newest question to a key, for apps that sign in without a page.
pub const PROMPT: &str = "__Host-porter-prompt";
pub const LANG: &str = "__Host-porter-lang";
pub const THEME: &str = "__Host-porter-theme";

/// The header, if it came exactly once.
pub fn only<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut all = h.get_all(name).iter();
    // An address may hold letters beyond ASCII.
    let one = std::str::from_utf8(all.next()?.as_bytes()).ok()?;
    all.next().is_none().then_some(one)
}

/// The visitor's address from the one header nginx writes. Missing, twice or odd: nobody's, and
/// the request is refused; never taken for the proxy's own address (18).
pub fn address(peer: SocketAddr, h: &HeaderMap, proxies: &[IpNet]) -> Option<IpAddr> {
    let peer = peer.ip().to_canonical();
    if !proxies.iter().any(|n| n.contains(&peer)) {
        return None;
    }
    only(h, "x-real-ip")?.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// Every value a cookie was sent with: another site under the domain can add a second one.
pub fn cookies<'a>(h: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .filter(move |(k, v)| *k == name && !v.is_empty())
        .map(|(_, v)| v)
        .take(4)
}

pub fn cookie(h: &HeaderMap, name: &str) -> Option<String> {
    cookies(h, name).next().map(String::from)
}

pub fn lang(h: &HeaderMap) -> Lang {
    match cookies(h, LANG).next() {
        Some("es") => Lang::Es,
        Some("en") => Lang::En,
        _ => {
            let a = h.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok());
            Lang::accepted(a.unwrap_or_default())
        }
    }
}

pub fn theme(h: &HeaderMap) -> Theme {
    match cookies(h, THEME).next() {
        Some("light") => Theme::Light,
        Some("dark") => Theme::Dark,
        _ => Theme::Auto,
    }
}

/// Browser and system from `User-Agent`, only words of ours: what was sent is never shown.
pub fn label(h: &HeaderMap) -> String {
    let ua = h
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let first = |all: &[(&str, &'static str)]| all.iter().find(|(k, _)| ua.contains(k)).map(|(_, v)| *v);
    // The others call themselves Chrome and Safari too, so those come last.
    let browser = first(&[
        ("Edg", "Edge"),
        ("OPR", "Opera"),
        ("Firefox", "Firefox"),
        ("Chrome", "Chrome"),
        ("Safari", "Safari"),
    ]);
    let system = first(&[
        ("Android", "Android"),
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Windows", "Windows"),
        ("Mac OS", "Mac"),
        ("Linux", "Linux"),
    ]);
    [browser, system].into_iter().flatten().collect::<Vec<_>>().join(", ")
}

/// Sent by a page of ours? The `Origin` must be exactly porter's: the other sites here count as the
/// "same site" for a browser, so its own protection does not help against them.
pub fn from_us(h: &HeaderMap, origin: &str) -> bool {
    let get = |n: &str| h.get(n).map(|v| v.to_str().unwrap_or("?"));
    get("origin") == Some(origin) && get("sec-fetch-site").is_none_or(|s| s == "same-origin")
}

/// Not sent by a page of another site: browsers always say where a request comes from, apps need not.
pub fn from_an_app(h: &HeaderMap, origin: &str) -> bool {
    let get = |n: &str| h.get(n).map(|v| v.to_str().unwrap_or("?"));
    get("origin").is_none_or(|o| o == origin) && get("sec-fetch-site").is_none_or(|s| s == "same-origin")
}

/// May what this request got wrong count towards a ban of its address? Any page can have its visitor's browser ask
/// for a dead link or send a form here. So what a browser says comes from elsewhere never counts, not even a link
/// that was opened: a page can open those too, and a link in a webmail looks the same. Who guesses with a program
/// sends neither header, and counts.
pub fn counts(h: &HeaderMap, origin: &str) -> bool {
    let typed = h.get("sec-fetch-site").is_some_and(|s| s == "none") && !h.contains_key("origin");
    typed || from_an_app(h, origin)
}

/// Form tokens: tied to the browser and to the session that saw the form. The key comes
/// from the sealing key, so an open form is still good after a restart.
pub struct Tokens([u8; 32]);

impl Tokens {
    pub fn new(seal_key: &[u8]) -> anyhow::Result<Self> {
        // Never the sealing key itself.
        let mut m = Hmac::<Sha256>::new_from_slice(seal_key)?;
        m.update(b"porter: form tokens, 1");
        Ok(Tokens(m.finalize().into_bytes().into()))
    }

    fn mac(&self, browser: &str, session: &str) -> Option<[u8; 32]> {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.0).ok()?;
        m.update(browser.as_bytes());
        m.update(b"\n");
        m.update(session.as_bytes());
        Some(m.finalize().into_bytes().into())
    }

    pub fn make(&self, browser: &str, session: &str) -> String {
        self.mac(browser, session).map(hex::encode).unwrap_or_default()
    }

    pub fn good(&self, browser: &str, session: &str, token: &str) -> bool {
        let Some(m) = self.mac(browser, session) else {
            return false;
        };
        !browser.is_empty() && bool::from(hex::encode(m).as_bytes().ct_eq(token.as_bytes()))
    }
}

/// Who asks.
pub struct Visit {
    pub app: Shared,
    pub ip: IpAddr,
    pub now: i64,
    pub look: Look,
    pub browser: String,
    pub new_browser: bool,
    pub main: Option<String>,
    pub known: Option<String>,
    pub session: Option<Session>,
    pub ours: bool,
    pub counts: bool,
    /// "Firefox, Linux": for the list of devices.
    pub label: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Asked {
    pub rd: String,
    pub id: String,
    pub back: String,
    pub lang: String,
    pub theme: String,
    pub code: String,
    /// An app's request, sealed.
    pub ask: String,
    pub choose: String,
    pub kind: String,
    pub before: String,
}

/// Everything any form here sends.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Sent {
    pub token: String,
    pub rd: String,
    pub id: String,
    pub name: String,
    pub password: Zeroizing<String>,
    pub keep: String,
    pub code: String,
    pub pin: Zeroizing<String>,
    pub prompt: String,
    pub answer: String,
    pub again: Zeroizing<String>,
    pub ask: String,
    pub not_home: String,
    pub email: String,
    pub places: String,
    pub days: String,
    pub until: String,
    pub wait: String,
    pub known_as: String,
    pub how: String,
    pub private: Zeroizing<String>,
    pub secret: Zeroizing<String>,
    /// Boxes called `gives:GROUP` and `one:GROUP`.
    #[serde(flatten)]
    pub rest: std::collections::HashMap<String, String>,
}

impl Sent {
    pub fn gives(&self) -> Vec<String> {
        self.boxes("gives:")
    }

    /// Where a password is enough: also said for what is not given.
    pub fn eased(&self) -> Vec<String> {
        self.boxes("one:")
    }

    /// All that an owner's form was filled in with, to be sent once more.
    pub fn filled(&self) -> Vec<(String, String)> {
        let own = [
            ("id", &self.id),
            ("name", &self.name),
            ("email", &self.email),
            ("places", &self.places),
            ("days", &self.days),
            ("until", &self.until),
            ("wait", &self.wait),
            ("known_as", &self.known_as),
            ("how", &self.how),
        ];
        let own = own.into_iter().filter(|(_, v)| !v.is_empty());
        let mut all: Vec<_> = own.map(|(k, v)| (k.to_string(), v.clone())).collect();
        let boxes = self.gives().into_iter().map(|g| format!("gives:{g}"));
        let boxes = boxes.chain(self.eased().into_iter().map(|g| format!("one:{g}")));
        all.extend(boxes.map(|b| (b, "1".to_string())));
        all
    }

    fn boxes(&self, called: &str) -> Vec<String> {
        let all = self.rest.keys().filter_map(|k| k.strip_prefix(called));
        let mut all: Vec<_> = all.map(String::from).collect();
        all.sort();
        all
    }
}

impl FromRequestParts<Shared> for Visit {
    type Rejection = Broke;

    async fn from_request_parts(r: &mut Parts, app: &Shared) -> Result<Self, Broke> {
        let peer = r
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .context("no peer address")?
            .0;
        let (h, here) = (&r.headers, r.uri.path());
        let ip = address(peer, h, &app.cfg.proxies);
        let ip = ip.context("a request without a visitor's address: is nginx set up for it?")?;
        let now = now();
        let main = cookie(h, MAIN);
        let session = match main.clone() {
            None => None,
            Some(m) => {
                let find = move |t: &Transaction| session::find(t, Cookie::Main(&m), now);
                app.store.change(find).await?
            }
        };
        let had = cookie(h, FORM);
        let new_browser = had.is_none();
        let browser = match had {
            Some(b) => b,
            None => Secret::new()?.expose().to_string(),
        };
        let id = session.as_ref().map_or("", |s| &s.id);
        let owner = |s: &Session| s.groups.owns(&app.cfg.owner_group);
        let look = Look {
            origin: app.cfg.origin.clone(),
            lang: lang(h),
            theme: theme(h),
            here: here.into(),
            token: app.tokens.make(&browser, id),
            who: session.as_ref().map(|s| s.name.clone()),
            tab: None,
            owner: session.as_ref().is_some_and(owner),
        };
        Ok(Visit {
            app: app.clone(),
            ip,
            now,
            look,
            browser,
            new_browser,
            main,
            known: cookie(h, KNOWN),
            session,
            ours: from_us(h, &app.cfg.origin),
            counts: counts(h, &app.cfg.origin),
            label: label(h),
        })
    }
}

impl Visit {
    /// Where changing the language leads back to, if not to this very address.
    pub fn at(mut self, here: impl Into<String>) -> Self {
        self.look.here = here.into();
        self
    }

    /// A form: from a page of ours, seen by this browser and session (17).
    pub fn good(&self, f: &Sent) -> bool {
        let id = self.session.as_ref().map_or("", |s| &s.id);
        self.ours && !self.new_browser && self.app.tokens.good(&self.browser, id, &f.token)
    }

    pub fn page(&self, status: StatusCode, m: Markup) -> Response {
        let mut r = finish(m.into_response(), &self.app.cfg.domain);
        *r.status_mut() = status;
        self.keep_browser(&mut r);
        r
    }

    pub fn keep_browser(&self, r: &mut Response) {
        if self.new_browser {
            put(r, FORM, &self.browser, None, None);
        }
    }

    /// A page again, with what was wrong if anything was.
    pub fn show(&self, wrong: bool, m: Markup) -> Response {
        self.page(if wrong { StatusCode::FORBIDDEN } else { StatusCode::OK }, m)
    }

    pub fn ok(&self, m: Markup) -> Answered {
        Ok(self.page(StatusCode::OK, m))
    }

    pub fn wants(&self, rd: &str) -> (Option<String>, String) {
        let u = self.app.cfg.target(rd);
        let site = u.as_ref().and_then(|u| u.host_str().map(String::from));
        (site, u.map(String::from).unwrap_or_default())
    }

    pub fn sign_in(&self, rd: &str, name: &str, say: Option<Sorry>) -> Response {
        let (site, rd) = self.wants(rd);
        // Of our own address only the app behind it says something.
        let ours = rd
            .strip_prefix(&self.app.cfg.origin)
            .is_some_and(|p| p.starts_with('/'));
        let site = if ours {
            crate::openid::app_of(&self.app, &rd, self.now)
        } else {
            site
        };
        let status = match say {
            None => StatusCode::OK,
            Some(Sorry::TooMany) => StatusCode::TOO_MANY_REQUESTS,
            Some(Sorry::Busy) => StatusCode::SERVICE_UNAVAILABLE,
            Some(_) => StatusCode::FORBIDDEN,
        };
        let look = Look {
            here: format!("/signin?rd={}", web::encode(&rd)),
            ..self.look.clone()
        };
        self.page(status, sign::signin(&look, site.as_deref(), &rd, name, say))
    }

    /// Their sign-in name; empty: nobody.
    pub fn name(&self) -> String {
        self.session.as_ref().map(|s| s.name.clone()).unwrap_or_default()
    }

    pub fn place(&self) -> String {
        self.ip.to_string()
    }

    /// A proof given again: new cookies, and on to a page of ours.
    pub fn proved(&self, c: &Cookies, then: &str) -> Answered {
        let mut r = to(then);
        self.cookies(&mut r, c);
        Ok(r)
    }

    pub fn cookies(&self, r: &mut Response, c: &Cookies) {
        let left = c.until.map(|u| u - self.now);
        put(r, MAIN, c.main.expose(), None, left);
        put(r, SITE, c.site.expose(), Some(&self.app.cfg.domain), left);
    }

    /// Who these new cookies are for.
    pub async fn session_of(&self, c: &Cookies) -> Result<Session> {
        let (main, now) = (c.main.expose().to_string(), self.now);
        let find = move |t: &Transaction| session::find(t, Cookie::Main(&main), now);
        let s = self.app.store.change(find).await?;
        s.context("a new session does not work")
    }

    /// The proof was right: new cookies, and on to where they wanted to go.
    pub async fn let_in(&self, c: &Cookies, rd: &str) -> Answered {
        let s = self.session_of(c).await?;
        let mut r = to(&self.app.onward(&s, rd, self.ip));
        self.cookies(&mut r, c);
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(all: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in all {
            h.append(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn whose_address() {
        let p = ["127.0.0.0/8".parse().unwrap()];
        let ask = |peer: &str, h: &[(&'static str, &str)]| {
            address(peer.parse().unwrap(), &headers(h), &p).map(|a| a.to_string())
        };
        let ok = Some("192.0.2.1".to_string());
        assert_eq!(ask("127.0.0.1:1", &[("x-real-ip", "192.0.2.1")]), ok);
        assert_eq!(ask("[::ffff:127.0.0.1]:1", &[("x-real-ip", "::ffff:192.0.2.1")]), ok);
        assert_eq!(ask("203.0.113.1:1", &[("x-real-ip", "192.0.2.1")]), None);
        assert_eq!(ask("127.0.0.1:1", &[]), None);
        assert_eq!(ask("127.0.0.1:1", &[("x-real-ip", "192.0.2.1, 192.0.2.2")]), None);
        let two = [("x-real-ip", "192.0.2.1"), ("x-real-ip", "192.0.2.2")];
        assert_eq!(ask("127.0.0.1:1", &two), None);
    }

    #[test]
    fn only_what_no_page_can_have_done_counts() {
        let o = "https://auth.example.org";
        let count = |h: &[(&'static str, &str)]| counts(&headers(h), o);
        assert!(count(&[]), "a program");
        assert!(
            count(&[("sec-fetch-site", "none"), ("sec-fetch-dest", "document")]),
            "typed"
        );
        assert!(count(&[("sec-fetch-site", "same-origin"), ("origin", o)]));
        for h in [
            &[("sec-fetch-site", "cross-site"), ("sec-fetch-dest", "image")][..],
            &[("sec-fetch-site", "cross-site"), ("sec-fetch-dest", "document")],
            &[("sec-fetch-site", "same-site"), ("sec-fetch-dest", "document")],
            &[("origin", "https://evil.example")],
            &[("origin", "null")],
            &[("sec-fetch-site", "none"), ("origin", "null")],
        ] {
            assert!(!count(h), "{h:?}");
        }
    }

    #[test]
    fn forms_of_ours() {
        let o = "https://auth.example.org";
        assert!(from_us(&headers(&[("origin", o)]), o));
        assert!(from_us(
            &headers(&[("origin", o), ("sec-fetch-site", "same-origin")]),
            o
        ));
        for h in [
            &[][..],
            &[("origin", "null")],
            &[("origin", "https://photos.example.org")],
            &[("origin", o), ("sec-fetch-site", "same-site")],
        ] {
            assert!(!from_us(&headers(h), o));
        }
        let t = Tokens::new(&[1; 32]).unwrap();
        let a = t.make("browser", "session");
        assert!(t.good("browser", "session", &a));
        assert!(!t.good("browser", "", &a) && !t.good("other", "session", &a));
        assert!(!t.good("", "", &t.make("", "")), "no cookie, no form");
        assert!(
            Tokens::new(&[1; 32]).unwrap().good("browser", "session", &a),
            "after a restart"
        );
        assert!(!Tokens::new(&[2; 32]).unwrap().good("browser", "session", &a));
    }

    #[test]
    fn a_cookie_sent_twice() {
        let h = headers(&[("cookie", "a=1; x=; b=2"), ("cookie", "a=3")]);
        assert_eq!(cookies(&h, "a").collect::<Vec<_>>(), ["1", "3"]);
        assert_eq!(cookie(&h, "x"), None);
    }
}
