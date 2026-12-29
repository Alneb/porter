// SPDX-License-Identifier: AGPL-3.0-or-later
//! Routes. The reverse proxy asks `/_gate/verify` about every request (auth_request) and
//! sends the gate the few calls it must answer itself:
//!
//! - `POST /Users/AuthenticateByName`, `/Users/AuthenticateWithQuickConnect` — sign-in
//! - `GET  /Users/Public` — always empty: account names are nobody's business
//! - `GET  <base>/start` — a browser signs in through porter (`<base>/issue` hands over)
//! - `GET  <base>/form`  — "use Jellyfin's form", remembered in this browser
//! - `GET|POST <base>/code` — a one-time code, for apps that only have a password field

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Bytes;
use axum::extract::FromRequestParts;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Json, State as Ext};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use tokio::time::timeout;

use crate::alerts::Alerts;
use crate::brake::{Full, Guesses};
use crate::codes::{Codes, Tried};
use crate::config::{Browser, Config, Password};
use crate::creds::{self, Device};
use crate::csrf::Csrf;
use crate::front::{self, Front};
use crate::jellyfin::{Jellyfin, Login, Odd, User};
use crate::pages::PREFERS_FORM;
use crate::people::{Entry, People};
use crate::porter::Porter;
use crate::routes::{Access, classify, segments};
use crate::state::{Known, State, Token, Whose, hash};
use crate::strangers::{LOOKUP_TIME, Strangers};
use crate::ui;
use crate::{net, page, pages, unix_now};

/// Tells the proxy where to send a browser whose page load was refused.
const REDIRECT: &str = "x-porter-redirect";
/// An app sends one token, at most in a few places. More is someone making the gate work.
const MAX_TOKENS: usize = 4;
/// The hash of this browser's token: only says "already signed in", opens nothing.
pub const SIGNED_IN: &str = "porter_jellyfin";
pub struct App {
    pub cfg: Config,
    pub jellyfin: Jellyfin,
    pub porter: Arc<Porter>,
    pub csrf: Csrf,
    pub state: State,
    pub codes: Codes,
    pub guesses: Guesses,
    pub front: Front,
    pub alerts: Alerts,
    pub strangers: Strangers,
    pub people: Option<People>,
}

pub fn router(app: Arc<App>) -> Router {
    let b = app.cfg.base_path.clone();
    Router::new()
        .route("/_gate/verify", get(verify))
        .route(&format!("{b}/start"), get(pages::start))
        .route(&format!("{b}/issue"), post(pages::issue))
        .route(&format!("{b}/form"), get(pages::form))
        .route(&format!("{b}/code"), get(pages::code_page).post(pages::code_make))
        .route(
            &format!("{b}/_/style.css"),
            get(|| async { page::asset("text/css; charset=utf-8", web::STYLE) }),
        )
        .route(
            &format!("{b}/_/signin.js"),
            get(|| async { page::asset("text/javascript; charset=utf-8", ui::SCRIPT) }),
        )
        .fallback(intercepted)
        .layer(DefaultBodyLimit::max(64 << 10))
        .with_state(app)
}

/// The caller's address, as the proxy says. Unclear: refused.
pub struct From(pub IpAddr);

impl FromRequestParts<Arc<App>> for From {
    type Rejection = StatusCode;

    async fn from_request_parts(r: &mut Parts, app: &Arc<App>) -> Result<Self, StatusCode> {
        let peer = r.extensions.get::<ConnectInfo<SocketAddr>>().map(|p| p.0);
        let ip = peer.and_then(|p| net::client_ip(p, &r.headers, &app.cfg.trusted_proxies));
        ip.map(From).ok_or_else(|| {
            tracing::error!(target: "gate", "the proxy did not say who asks (one X-Real-IP)");
            StatusCode::FORBIDDEN
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Yes,
    No,
    /// Jellyfin could not be asked.
    Unsure,
}

/// Every app asks something before it signs in.
const BEFORE_SIGN_IN: &str = "no token";
/// The same for a picture or a film.
const BEFORE_PICTURES: &str = "media without a token";
/// How long an app may take to be signed in before the owner hears that it isn't.
const SETTLES: std::time::Duration = std::time::Duration::from_secs(120);

enum Verdict {
    Allow,
    /// Jellyfin could not be asked. Not a 401: apps forget their sign-in on that.
    Later,
    /// Not signed in.
    SignIn(&'static str),
    /// A browser opening the page: send it to the gate's sign-in.
    Browser,
    Forbidden(&'static str),
}

async fn verify(Ext(app): Ext<Arc<App>>, From(ip): From, headers: HeaderMap) -> Response {
    // As bytes: a path may hold raw UTF-8.
    let get = |n: &str| headers.get(n).map(|v| String::from_utf8_lossy(v.as_bytes()));
    let (Some(method), Some(uri)) = (get("x-original-method"), get("x-original-uri")) else {
        tracing::error!(target: "gate", "the proxy did not say what was asked (X-Original-Method, X-Original-URI)");
        return match app.cfg.enforce {
            true => StatusCode::FORBIDDEN.into_response(),
            false => StatusCode::NO_CONTENT.into_response(),
        };
    };
    let method: &str = &method;
    let (path, query) = uri.split_once('?').unwrap_or((&uri, ""));
    let verdict = app.judge(method, path, query, &headers, ip).await;
    let why = match verdict {
        Verdict::Allow => return StatusCode::NO_CONTENT.into_response(),
        Verdict::SignIn(w) | Verdict::Forbidden(w) => w,
        Verdict::Browser => "a browser, not signed in",
        Verdict::Later => "Jellyfin could not be asked",
    };
    let short = |s: &str| s.chars().take(60).collect::<String>();
    let d = creds::device(&headers);
    let agent = short(&get("user-agent").unwrap_or_default());
    let (client, device) = (short(&d.client), short(&d.device));
    // Never the query: it may hold a token. `report` reads this line.
    tracing::info!(target: "gate", %ip, enforce = app.cfg.enforce, method, path, agent, client, device, "refused: {why}");
    if !app.cfg.enforce {
        return StatusCode::NO_CONTENT.into_response();
    }
    if matches!(verdict, Verdict::SignIn(_) | Verdict::Forbidden(_)) {
        let now = unix_now();
        match app.state.whose(&d.id, ip, now) {
            // Somebody new at a friend's home, about to sign in.
            Some(Whose::Home(_)) if why == BEFORE_SIGN_IN => {}
            // Never let through, signed in or not: only the log needs to know.
            Some(Whose::Home(_)) if matches!(verdict, Verdict::Forbidden(_)) => {}
            // An app may ask for its pictures a moment before it is signed in, and is let in then (2026-12-28: the owner
            // was told of a friend who was watching).
            Some(whose) if why == BEFORE_PICTURES => {
                let app = app.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(SETTLES).await;
                    let now = unix_now();
                    if !app.state.leased(ip, now) {
                        app.alerts.refused(&whose, &d, ip, why, now);
                    }
                });
            }
            Some(whose) => app.alerts.refused(&whose, &d, ip, why, now),
            None => {}
        }
    }
    match verdict {
        Verdict::Forbidden(_) => StatusCode::FORBIDDEN.into_response(),
        Verdict::Browser => (StatusCode::UNAUTHORIZED, [(REDIRECT, app.cfg.start())]).into_response(),
        // nginx makes it a 500.
        Verdict::Later => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        _ => StatusCode::UNAUTHORIZED.into_response(),
    }
}

impl App {
    async fn judge(
        self: &Arc<Self>,
        method: &str,
        path: &str,
        query: &str,
        headers: &HeaderMap,
        ip: IpAddr,
    ) -> Verdict {
        let now = unix_now();
        let access = classify(method, path);
        if access == Access::Refused {
            return Verdict::Forbidden("not a route this gate lets through");
        }
        let tokens = creds::tokens(headers, query);
        if tokens.len() > MAX_TOKENS {
            return Verdict::Forbidden("too many tokens");
        }
        let (mut known, mut unsure) = (!tokens.is_empty(), false);
        for t in &tokens {
            // No early exit: every known token renews its lease.
            match self.accepts(t, headers, ip, now).await {
                Answer::Yes => {}
                Answer::No => known = false,
                Answer::Unsure => (known, unsure) = (false, true),
            }
        }
        match access {
            Access::Open if self.wants_portal(method, path, headers) => Verdict::Browser,
            // Pages opened with an expired token must still reach the sign-in form.
            Access::Open => Verdict::Allow,
            Access::Media if known || self.state.leased(ip, now) => Verdict::Allow,
            // Perhaps the pictures of a device nobody could be asked about.
            Access::Media if tokens.is_empty() && self.strangers.unanswered() => Verdict::Later,
            _ if tokens.is_empty() && net::contains(&self.cfg.api_key_networks, ip) => {
                Verdict::SignIn("no token, at home")
            }
            // An app that forgot its token for pictures or a film; the plain one also comes before every sign-in.
            Access::Media if tokens.is_empty() => Verdict::SignIn(BEFORE_PICTURES),
            _ if tokens.is_empty() => Verdict::SignIn(BEFORE_SIGN_IN),
            _ if unsure => Verdict::Later,
            _ if !known => Verdict::SignIn("unknown token"),
            Access::Admin if !self.cfg.may_administer(ip) => Verdict::Forbidden("administration from outside"),
            _ => {
                if method == "POST" && segments(path).is_some_and(|s| s == ["sessions", "logout"]) {
                    self.forget(&tokens);
                }
                Verdict::Allow
            }
        }
    }

    /// Is this token one of ours (or, while introducing the gate, a person's at Jellyfin)?
    async fn accepts(self: &Arc<Self>, token: &str, headers: &HeaderMap, ip: IpAddr, now: i64) -> Answer {
        let h = hash(token);
        match self.state.touch(&h, ip, now) {
            Known::Yes { recheck } => {
                if recheck {
                    let (app, token) = (self.clone(), token.to_string());
                    tokio::spawn(async move { app.recheck(&token).await });
                }
                return Answer::Yes;
            }
            Known::No if net::contains(&self.cfg.api_key_networks, ip) => {
                self.learn(token, h, headers, ip, now).await;
                return Answer::Yes;
            }
            Known::No => {}
        }
        if !self.cfg.adopt_existing || self.strangers.recent(&h, now) {
            return Answer::No;
        }
        let turn = async {
            // Too many waiting already: no, rather than one more.
            let _place = self.strangers.waiting.try_acquire().ok()?;
            let turn = timeout(LOOKUP_TIME, self.strangers.asking.acquire()).await;
            turn.ok()?.ok()
        };
        let Some(_turn) = turn.await else {
            return Answer::Unsure;
        };
        match self.ask(token).await {
            // Past their limit, it was pushed out before: taking it back would make the limit nothing.
            Some(Some(u)) if self.full(&u, headers) => {
                self.strangers.add(h, now);
                Answer::No
            }
            Some(Some(u)) => {
                self.adopt(&u, h.clone(), &creds::device(headers), ip, now);
                match self.state.touch(&h, ip, now) {
                    Known::Yes { .. } => Answer::Yes,
                    Known::No => Answer::No,
                }
            }
            Some(None) => {
                self.strangers.add(h, now);
                Answer::No
            }
            None => Answer::Unsure,
        }
    }

    /// Whose token this is: `Some(None)` nobody's, `None` when Jellyfin does not say. After a few
    /// failures nobody asks for a moment, so an outage costs a few lookups, not one per request.
    async fn ask(&self, token: &str) -> Option<Option<User>> {
        if self.strangers.away() {
            return None;
        }
        let start = Instant::now();
        let asked = timeout(LOOKUP_TIME, self.jellyfin.owner(token)).await;
        match asked.unwrap_or_else(|e| Err(e.into())) {
            Ok(u) => {
                self.strangers.answered();
                Some(u.filter(|u| !u.policy.is_disabled))
            }
            Err(e) => {
                tracing::error!(target: "gate", "asking Jellyfin whose token this is: {e:#}");
                match e.is::<Odd>() {
                    true => self.strangers.answered(),
                    false => self.strangers.no_answer(start),
                }
                None
            }
        }
    }

    /// Where API keys work every token passes, so a device only used there would stay unknown:
    /// refused elsewhere later, and without a lease for its pictures here. Asked before
    /// answering, or its first page would lack them; never changes this answer.
    async fn learn(&self, token: &str, h: String, headers: &HeaderMap, ip: IpAddr, now: i64) {
        if !self.cfg.adopt_existing || !self.strangers.turn_inside(&h, now) {
            return;
        }
        // Busy: a later request asks.
        let asked = match self.strangers.asking.try_acquire() {
            Ok(_turn) => self.ask(token).await,
            Err(_) => None,
        };
        match asked {
            Some(Some(u)) if self.full(&u, headers) => self.strangers.nobodys(h, now),
            Some(Some(u)) => {
                self.adopt(&u, h.clone(), &creds::device(headers), ip, now);
                self.state.touch(&h, ip, now);
            }
            // An API key, or a token Jellyfin has ended.
            Some(None) => self.strangers.nobodys(h, now),
            None => self.strangers.soon_again(h, now),
        }
    }

    /// How many devices this account may have.
    fn most(&self, user_id: &str) -> usize {
        let max = self.people.as_ref().and_then(|p| p.devices(user_id));
        max.unwrap_or(usize::MAX)
    }

    /// Has as many devices as they may, and this is not one of them.
    fn full(&self, u: &User, headers: &HeaderMap) -> bool {
        self.state.devices(&u.id) >= self.most(&u.id) && !self.state.has_device(&u.id, &creds::device(headers).id)
    }

    fn adopt(&self, u: &User, h: String, d: &Device, ip: IpAddr, now: i64) {
        let t = Token::new(&u.name, &u.id, d, now);
        tracing::info!(
            target: "gate", %ip,
            user = u.name,
            device = t.device,
            client = t.client,
            "adopted an existing sign-in"
        );
        // Several at once may all have found room.
        self.state.add(self.most(&u.id), h, t);
    }

    /// Forget a token Jellyfin has ended. When it cannot answer, the token stays: Jellyfin
    /// checks it again itself.
    async fn recheck(&self, token: &str) {
        match self.jellyfin.owner(token).await {
            Ok(Some(u)) if !u.policy.is_disabled => {}
            Ok(_) => self.forget(&[token.to_string()]),
            Err(e) => tracing::warn!(target: "gate", "confirming a token: {e:#}"),
        }
    }

    fn forget(&self, tokens: &[String]) {
        for t in tokens {
            self.state.remove(&hash(t));
        }
    }

    /// A real browser opening Jellyfin's page without being signed in.
    fn wants_portal(&self, method: &str, path: &str, headers: &HeaderMap) -> bool {
        let opens_page = method == "GET"
            && segments(path).is_some_and(|s| s.is_empty() || s == ["web"] || s == ["web", "index.html"]);
        self.cfg.browser != Browser::Form
            && opens_page
            && creds::is_browser(headers)
            && net::cookie(headers, PREFERS_FORM).is_none()
            && !net::cookie(headers, SIGNED_IN).is_some_and(|h| self.state.knows(&h))
    }

    /// Record a sign-in Jellyfin just answered.
    pub fn record(self: &Arc<Self>, l: &Login, d: &Device, how: &str, ip: IpAddr) {
        let (h, now) = (hash(&l.token), unix_now());
        let t = Token::new(&l.user.name, &l.user.id, d, now);
        let new = !self.state.has_device(&l.user.id, &d.id);
        self.state.add(self.most(&l.user.id), h.clone(), t);
        self.state.touch(&h, ip, now);
        tracing::info!(target: "gate", %ip, user = l.user.name, client = d.client, device = d.device, "signed in ({how})");
        if new {
            self.tell(l.user.id.clone(), ip);
        }
    }

    /// One of porter's people, on a device not seen before: they hear of it.
    fn tell(self: &Arc<Self>, user_id: String, ip: IpAddr) {
        let app = self.clone();
        tokio::spawn(async move {
            let Some(p) = &app.people else { return };
            let Some(name) = p.of(&user_id) else { return };
            if let Err(e) = p.porter.new_device(&name, ip).await {
                tracing::error!(target: "gate", "telling porter of a new device: {e:#}");
            }
        });
    }

    pub fn set_cookie(&self, name: &str, value: &str, max_age: u32) -> HeaderValue {
        let secure = if self.cfg.public_origin.starts_with("https:") {
            "; Secure"
        } else {
            ""
        };
        // Hex digests and constants only: always a valid header.
        HeaderValue::from_str(&format!(
            "{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}"
        ))
        .unwrap_or_else(|_| HeaderValue::from_static(""))
    }
}

/// 400 days, the most browsers keep.
pub const LONG: u32 = 400 * 24 * 3600;

// ── the calls the gate answers itself ───────────────────────────────────────

async fn intercepted(
    Ext(app): Ext<Arc<App>>,
    From(ip): From,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let segs = segments(uri.path()).unwrap_or_default();
    let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let mut r = match (method.as_str(), segs.as_slice()) {
        ("OPTIONS", _) => {
            let mut r = StatusCode::NO_CONTENT.into_response();
            if let Some(asked) = headers.get(header::ACCESS_CONTROL_REQUEST_HEADERS) {
                r.headers_mut()
                    .insert(header::ACCESS_CONTROL_ALLOW_HEADERS, asked.clone());
            }
            r
        }
        ("GET" | "HEAD", s) if let Some(path) = front::copied(s) => {
            app.front.copy(&app.jellyfin, &app.cfg.public_origin, path).await
        }
        ("POST", ["system", "ping"]) => {
            let origin = &app.cfg.public_origin;
            app.front.copy(&app.jellyfin, origin, "/System/Ping").await
        }
        ("GET" | "HEAD", ["getutctime"]) => front::clock(),
        ("POST", ["quickconnect", "initiate"]) => {
            let d = creds::device(&headers);
            app.front.quick_start(&app.jellyfin, &d, ip, unix_now()).await
        }
        ("GET", ["quickconnect", "connect"]) => {
            let (d, q) = (creds::device(&headers), uri.query().unwrap_or_default());
            app.front.quick_state(&app.jellyfin, &d, ip, q).await
        }
        ("GET" | "HEAD", ["users", "public"]) => Json(serde_json::json!([])).into_response(),
        ("POST", ["users", "authenticatebyname"]) => {
            // To its end, though the app may give up waiting: it can make an account, and a try is counted at
            // the start and given back only when it was a good one.
            let (all, sent) = (app.clone(), headers.clone());
            let work = async move { login(&all, ip, &sent, &body).await };
            let done = crate::to_the_end(work).await;
            done.unwrap_or_else(|| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        ("POST", ["users", "authenticatewithquickconnect"]) => quick_connect(&app, ip, &headers, &body).await,
        _ => StatusCode::NOT_FOUND.into_response(),
    };
    // As Jellyfin does: some apps are pages of another origin. No cookie is involved.
    r.headers_mut()
        .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    r
}

/// A string field of a JSON object, its name in any case (Jellyfin does the same).
fn field(body: &[u8], name: &str) -> Option<String> {
    let v: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(body).ok()?;
    v.into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.as_str().map(String::from))
}

fn wrong() -> Response {
    (StatusCode::UNAUTHORIZED, "Invalid username or password.").into_response()
}

pub fn broken(what: &str, e: &anyhow::Error) -> Response {
    tracing::error!(target: "gate", "{what}: {e:#}");
    (
        StatusCode::BAD_GATEWAY,
        "Jellyfin is not answering. Try again in a moment.",
    )
        .into_response()
}

/// One of porter's people may have been paused, or have ended everything, after making a code.
async fn still_theirs(app: &App, u: &User, made: i64) -> anyhow::Result<bool> {
    let Some((people, name)) = app.people.as_ref().and_then(|p| Some((p, p.of(&u.id)?))) else {
        return Ok(true);
    };
    let entry = people.known(&app.jellyfin, &app.state, &name).await?;
    Ok(matches!(entry, Entry::Welcome(_)) && made > people.out_at(&name))
}

/// Where a sign-in comes from, as a browser says it. Apps that are no web page say nothing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    /// Ours, or no page at all.
    Ours,
    /// Of another site: any page its visitor looks at can send this, to get their address banned.
    Foreign,
    /// Without an address: an app on a television, or a page that hides where it is from.
    Hidden,
}

fn page_of(h: &HeaderMap, origin: &str) -> Page {
    let get = |n: &str| h.get(n).map(|v| v.to_str().unwrap_or("?"));
    let same = get("sec-fetch-site").is_none_or(|s| s == "same-origin" || s == "none");
    match get("origin") {
        Some(o) if o == origin.trim_end_matches('/') && same => Page::Ours,
        None if same => Page::Ours,
        Some(o) if o == "null" || o.starts_with("file:") => Page::Hidden,
        _ => Page::Foreign,
    }
}

async fn login(app: &Arc<App>, ip: IpAddr, headers: &HeaderMap, body: &[u8]) -> Response {
    let page = page_of(headers, &app.cfg.public_origin);
    if page == Page::Foreign {
        // Nothing is tried and nothing counts.
        return (StatusCode::FORBIDDEN, "Not from another site.").into_response();
    }
    // The line a ban by address counts: never for what a page its visitor only looks at may have sent.
    let counts = page == Page::Ours;
    let (Some(name), Some(pw)) = (field(body, "username"), field(body, "pw")) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // One spelling for every question below.
    let name = name.trim().to_lowercase();
    let now = unix_now();
    let d = creds::device(headers);
    let tell = |why: &str| {
        if let Some(whose) = app.state.whose(&d.id, ip, now) {
            app.alerts.refused(&whose, &d, ip, why, now);
        }
    };
    // Their name in Jellyfin, which is what `state` goes by.
    let theirs = app.people.as_ref().and_then(|p| p.account_of(&name));
    let before = app.state.known(theirs.as_deref().unwrap_or(&name), &d.id, ip, now);
    let before = before.as_ref();
    let full = |what: Full| {
        // An account that strangers used up is no fault of this address: it may be the owner's.
        if counts && what == Full::Place {
            tracing::warn!(target: "gate", %ip, "sign-in refused: too many wrong tries");
        }
        tell("too many wrong passwords, wait 15 minutes");
        (StatusCode::TOO_MANY_REQUESTS, "Too many tries. Wait 15 minutes.").into_response()
    };
    if let Err(what) = app.guesses.place(ip, &name, before, now) {
        return full(what);
    }
    let account = app.cfg.by_jellyfin(&name);
    let refused = |why: &str| {
        // The address first: the rest is the client's own text (a ban rule reads this line).
        // What nobody is called may be a password in the wrong field.
        let user = account.map_or("?", |a| &a.jellyfin);
        if counts {
            tracing::warn!(target: "gate", %ip, user, client = d.client, "sign-in refused: {why}");
        } else {
            tracing::info!(target: "gate", %ip, user, client = d.client, "from a page that does not say whose: {why}");
        }
        wrong()
    };
    // By a rule, not by a typing mistake: the owner hears of it.
    let by_rule = |why: &str| {
        tell(why);
        refused(why)
    };
    let tried = app.codes.redeem(&name, &pw, now);
    let guessed = matches!(tried, Tried::Wrong);
    if let Tried::Right(code) = tried {
        let l = match app.jellyfin.user_named(&name).await {
            Ok(Some(u)) if u.policy.is_disabled => return by_rule("disabled in Jellyfin"),
            Ok(Some(u)) => match still_theirs(app, &u, code.made).await {
                Ok(true) => app.jellyfin.issue(&u, &d, ip).await,
                Ok(false) => return refused("paused, or signed out everywhere since the code was made"),
                Err(e) => Err(e),
            },
            Ok(None) => return refused("no such Jellyfin user"),
            Err(e) => Err(e),
        };
        if l.is_err() {
            app.codes.put_back(&name, code);
        }
        app.guesses.place_back(ip, &name, before);
        return match l {
            Ok(l) => signed_in(app, &l, &d, "one-time code", ip, headers),
            Err(e) => broken("signing in with a code", &e),
        };
    }
    // After the codes: they are too long to guess, and let the owner in while strangers try the account.
    if let Err(what) = app.guesses.account(&name, before, now) {
        if !guessed {
            app.guesses.place_back(ip, &name, before);
        }
        return full(what);
    }
    let not_tried = || {
        if guessed {
            app.guesses.account_back(&name, before);
        } else {
            app.guesses.give_back(ip, &name, before);
        }
    };
    // One of porter's people. A listed account keeps its own rules below.
    if let (Some(people), None) = (&app.people, account) {
        let l = match people
            .sign_in(&app.jellyfin, &app.state, &name, &pw, ip, before.is_some())
            .await
        {
            Ok(Entry::Unknown) => None,
            Ok(Entry::Refused(why)) => return refused(why),
            // Listed under the name Jellyfin has for them: then their own rule counts, below.
            Ok(Entry::Welcome(user)) if app.cfg.by_jellyfin(&user.name).is_some() => {
                return by_rule("listed under another name");
            }
            Ok(Entry::Welcome(user)) => Some(app.jellyfin.issue(&user, &d, ip).await),
            Err(e) => Some(Err(e)),
        };
        if let Some(l) = l {
            return match l {
                Ok(l) => {
                    app.guesses.give_back(ip, &name, before);
                    signed_in(app, &l, &d, "porter's password", ip, headers)
                }
                Err(e) => {
                    not_tried();
                    broken("signing in with porter's password", &e)
                }
            };
        }
    }
    let local = app.cfg.is_local(ip);
    let allowed = match account.map(|a| a.password) {
        Some(Password::Always) => true,
        Some(Password::Local) => local,
        Some(Password::Never) => false,
        None => true,
    };
    if !allowed && app.cfg.enforce {
        return by_rule("this account needs a one-time code here");
    }
    let l = match app.jellyfin.by_password(&name, &pw, &d, ip).await {
        Ok(Some(l)) => l,
        Ok(None) => return refused("wrong password"),
        Err(e) => {
            not_tried();
            return broken("signing in", &e);
        }
    };
    // Whose account it really is, whatever name was typed: Jellyfin may read a name in more ways than this
    // gate, and an account may have been renamed.
    let porters = app.people.as_ref().is_some_and(|p| p.of(&l.user.id).is_some());
    let other_rule = account.is_none() && app.cfg.by_jellyfin(&l.user.name).is_some();
    // An administrator nobody listed: a password alone is not enough from outside.
    let unlisted_admin = l.user.policy.is_administrator && account.is_none() && !local;
    if porters || app.cfg.enforce && (other_rule || unlisted_admin) {
        if let Err(e) = app.jellyfin.end(&l.token).await {
            tracing::error!(target: "gate", user = l.user.name, "ending a refused session: {e:#}");
        }
        return by_rule(match unlisted_admin {
            true => "an administrator, from outside, with only a password",
            false => "an account with rules of its own, under another spelling",
        });
    }
    if !allowed || unlisted_admin {
        tracing::info!(target: "gate", %ip, user = l.user.name, "would refuse this password sign-in");
    }
    app.guesses.give_back(ip, &name, before);
    signed_in(app, &l, &d, "password", ip, headers)
}

async fn quick_connect(app: &Arc<App>, ip: IpAddr, headers: &HeaderMap, body: &[u8]) -> Response {
    let Some(secret) = field(body, "secret") else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let d = creds::device(headers);
    match app.jellyfin.by_quick_connect(&secret, &d, ip).await {
        // Its approval came through the gate, from someone signed in.
        Ok(Some(l)) if !l.user.policy.is_disabled => signed_in(app, &l, &d, "Quick Connect", ip, headers),
        Ok(_) => wrong(),
        Err(e) => broken("Quick Connect", &e),
    }
}

/// Record the token, then give the app Jellyfin's own answer. Not recorded = not given:
/// the app would hold a token the gate refuses.
fn signed_in(app: &Arc<App>, l: &Login, d: &Device, how: &str, ip: IpAddr, h: &HeaderMap) -> Response {
    app.record(l, d, how, ip);
    let mut r = (
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        l.body.clone(),
    )
        .into_response();
    if h.contains_key("sec-fetch-site") {
        r.headers_mut()
            .append(header::SET_COOKIE, app.set_cookie(SIGNED_IN, &hash(&l.token), LONG));
    }
    r
}
