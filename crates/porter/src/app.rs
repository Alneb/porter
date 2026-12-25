// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `porter serve` holds while it runs, and its addresses.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rules::{Answer, Ask, Proof, Rules};
use signin::key::Keys;
use signin::password::Passwords;
use signin::session::Session;
use store::{Seal, Store};
use url::Url;
use web::encode;
use zeroize::Zeroizing;

use jellyfin::notify::Notifier;

use crate::answer::{asset, to};
use crate::config::Config;
use crate::visitor::Tokens;
use crate::{about, accounts, api, app_tokens, door, enter, links, me, openid, owner};

pub struct App {
    /// Shared with the helpers.
    pub pass_key: Option<String>,
    pub cfg: Config,
    pub store: Store,
    pub seal: Seal,
    pub rules: Rules,
    pub keys: Keys,
    pub passwords: Passwords,
    pub tokens: Tokens,
    pub openid: Option<openid::Apps>,
    pub notify: Option<Notifier>,
    /// What the helper said last.
    pub accounts: std::sync::Mutex<inside::Accounts>,
}

pub type Shared = Arc<App>;

impl App {
    pub fn open(cfg: Config) -> Result<Shared> {
        let store = Store::open(&cfg.database)?;
        Self::read(cfg, store)
    }

    /// To try things out: nothing stays.
    pub fn in_memory(cfg: Config) -> Result<Shared> {
        Self::read(cfg, Store::memory()?)
    }

    fn read(cfg: Config, store: Store) -> Result<Shared> {
        let key = std::fs::read_to_string(&cfg.seal_key_file);
        let key = Zeroizing::new(key.context("reading the sealing key")?);
        let key = Zeroizing::new(hex::decode(key.trim()).context("the sealing key is hex")?);
        let seal = Seal::new(&key)?;
        Self::with(cfg, store, seal, Passwords::new(2, 16)?)
    }

    pub fn with(cfg: Config, store: Store, seal: Seal, passwords: Passwords) -> Result<Shared> {
        let host = Url::parse(&cfg.origin)?;
        let host = host.host_str().context("origin")?.to_string();
        let pass_key = cfg.inside.as_ref().map(|i| ::inside::key(&i.key_file)).transpose()?;
        Ok(Arc::new(App {
            pass_key,
            rules: Rules::parse(&cfg.rules).context("rules")?,
            // As Authelia: keys are made for the address people sign in at.
            keys: Keys::new(&host, &cfg.origin)?,
            tokens: Tokens::new()?,
            openid: cfg.openid.as_ref().map(openid::Apps::new).transpose()?,
            notify: cfg.notify_url.as_deref().map(Notifier::new).transpose()?,
            accounts: std::sync::Mutex::default(),
            cfg,
            store,
            seal,
            passwords,
        }))
    }

    /// The people in the configuration, before anybody is let in.
    pub async fn follow(&self) -> Result<()> {
        let all = self.cfg.listed()?;
        let gives: Vec<String> = self.cfg.gives.iter().map(|g| g.group.clone()).collect();
        self.store
            .change(move |t| people::listed::follow(t, &all, &gives, now()))
            .await
    }

    /// `path`: with its query, as the visitor sent it.
    pub fn may(&self, s: Option<&Session>, host: &str, path: &str, method: &str, ip: IpAddr) -> Answer {
        // What does not parse the way an app would read it is refused (20).
        let Some(path) = rules::clean_path(path).filter(|_| !rules::ambiguous(path)) else {
            return Answer::Refuse;
        };
        let proof = match s {
            None => Proof::None,
            Some(s) if s.second_at.is_some() => Proof::Two,
            Some(_) => Proof::One,
        };
        let answer = |groups: &[String], proof| {
            let ask = Ask {
                user: s.map(|s| &s.name[..]),
                groups,
                host,
                path_query: &path,
                method,
                ip,
            };
            self.rules.answer(&ask, proof)
        };
        let said = answer(s.map_or(&[], |s| &s.groups[..]), proof);
        let Some(s) = s.filter(|s| said == Answer::SecondFactor && !s.eased.is_empty()) else {
            return said;
        };
        // Only what these groups alone open: a rule for everybody, or for a group they have from the
        // configuration, asks for both as before.
        let others: Vec<String> = s.groups.iter().filter(|g| !s.eased.contains(g)).cloned().collect();
        let opens = |groups: &[String]| answer(groups, Proof::Two) == Answer::Open;
        if opens(&s.eased) && !opens(&others) {
            Answer::Open
        } else {
            said
        }
    }

    /// To the second factor, and back to this page of ours.
    pub fn second_for(&self, page: &str) -> Response {
        to(&format!("/second?rd={}", encode(&format!("{}{page}", self.cfg.origin))))
    }

    /// The next page for somebody signed in: where they wanted to go, or what that still needs.
    pub fn onward(&self, s: &Session, rd: &str, ip: IpAddr) -> String {
        let Some(u) = self.cfg.target(rd) else {
            return "/me".into();
        };
        // Back to an app's request: that page decides for itself.
        let ours = ["/app", "/people", "/tokens"];
        if u.origin().ascii_serialization() == self.cfg.origin && ours.contains(&u.path()) {
            return u.into();
        }
        let rd = encode(u.as_str());
        let path = u[url::Position::BeforePath..url::Position::AfterQuery].to_string();
        match self.may(Some(s), u.host_str().unwrap_or_default(), &path, "GET", ip) {
            Answer::Open => u.into(),
            Answer::SecondFactor => format!("/second?rd={rd}"),
            Answer::Refuse | Answer::SignIn => format!("/refused?rd={rd}"),
        }
    }
}

pub fn router(app: Shared) -> Router {
    Router::new()
        .route("/", get(enter::home))
        .route("/style.css", get(|| async { asset("text/css", web::STYLE.as_bytes()) }))
        .route(
            "/keys.js",
            get(|| async { asset("text/javascript", web::KEYS_JS.as_bytes()) }),
        )
        .route(
            "/icon.svg",
            get(|| async { asset("image/svg+xml", web::ICON.as_bytes()) }),
        )
        .route("/icon.png", get(|| async { asset("image/png", web::ICON_PNG) }))
        .route("/favicon.ico", get(|| async { asset("image/png", web::ICON_PNG) }))
        .route("/look", get(enter::look))
        .route("/signin", get(enter::signin_page).post(enter::signin_password))
        .route("/signin/key/ask", post(enter::signin_key_ask))
        .route("/signin/key", post(enter::signin_key))
        .route("/second", get(enter::second_page))
        .route("/second/code", post(enter::second_code))
        .route("/second/key/ask", post(enter::second_key_ask))
        .route("/second/key", post(enter::second_key))
        .route("/me", get(me::hub))
        .route("/password", get(me::ways_page))
        .route("/password/new", get(me::password_page).post(me::password))
        .route("/keys/add/ask", post(me::key_ask))
        .route("/keys/add", post(me::key_add))
        .route("/keys/remove", post(me::key_remove))
        .route("/switching", post(me::switching))
        .route("/again", get(me::again_page).post(me::again))
        .route("/again/key/ask", post(me::again_key_ask))
        .route("/again/key", post(me::again_key))
        .route("/devices", get(me::devices))
        .route("/devices/end", post(me::device_end))
        .route("/devices/end-others", post(me::devices_end))
        .route("/accounts", get(accounts::accounts_page))
        .route("/accounts/prove", get(accounts::prove_page))
        .route("/accounts/switch", post(accounts::switch))
        .route("/accounts/switch/key/ask", post(accounts::switch_key_ask))
        .route("/accounts/switch/key", post(accounts::switch_key))
        .route("/accounts/forget", post(accounts::forget))
        .route("/signout", post(accounts::signout))
        .route("/logout", get(accounts::logout))
        .route("/people", get(owner::list))
        .route("/people/one", get(owner::one))
        .route("/people/opens", post(owner::set_opens))
        .route("/people/pause", post(owner::pause))
        .route("/people/resume", post(owner::resume))
        .route("/people/let-in", post(owner::let_in))
        .route("/people/remove", get(owner::sure).post(owner::remove))
        .route("/people/sign-out", post(owner::sign_out))
        .route("/people/new-password", post(owner::new_password))
        .route("/people/lost-key", post(owner::lost_key))
        .route("/about", get(about::mine).post(about::mine_save))
        .route("/email", get(about::email).post(about::email_save))
        .route("/email/backup", get(about::backup).post(about::backup_add))
        .route("/email/backup/remove", post(about::backup_remove))
        .route("/codes", get(about::codes).post(about::codes_on))
        .route("/codes/remove", post(about::codes_off))
        .route("/people/about", get(about::theirs).post(about::theirs_save))
        .route("/people/email", get(about::their_email).post(about::their_email_save))
        .route("/lost", get(links::lost_page).post(links::lost))
        .route("/recover", get(links::recover_page).post(links::recover))
        .route("/people/invite", get(owner::invite_page).post(owner::invite))
        .route("/people/invite/close", post(owner::invite_close))
        .route("/people/invite/link", post(owner::invite_link))
        .route("/people/log", get(owner::log))
        .route("/join", get(links::join_page).post(links::join))
        .route("/forgot", get(links::forgot_page).post(links::forgot))
        .route("/reset", get(links::reset_page).post(links::reset))
        .route("/confirm", get(links::confirm_page).post(links::confirm))
        .route(
            "/confirm-backup",
            get(links::confirm_backup_page).post(links::confirm_backup),
        )
        .route("/tokens", get(app_tokens::list))
        .route("/tokens/new", get(app_tokens::new_page).post(app_tokens::new))
        .route("/tokens/revoke", post(app_tokens::revoke))
        // Where latchkey answered, so nginx asks the same way.
        .route("/tokens/_/verify", get(app_tokens::verify))
        // As Authelia's, so the apps need no change.
        .route(
            "/api/oidc/authorization",
            get(openid::authorization).post(openid::authorization_form),
        )
        .route("/api/oidc/token", post(openid::token).options(openid::preflight))
        .route(
            "/api/oidc/revocation",
            post(openid::revocation).options(openid::preflight),
        )
        .route(
            "/api/oidc/userinfo",
            get(openid::userinfo).post(openid::userinfo).options(openid::preflight),
        )
        .route("/.well-known/openid-configuration", get(openid::discovery))
        .route("/.well-known/oauth-authorization-server", get(openid::discovery))
        .route("/jwks.json", get(openid::jwks))
        .route("/app", get(openid::page).post(openid::choice))
        .route("/app/key", post(openid::key_answer))
        .route("/app/key/ask", post(openid::key_ask))
        .route("/app/cancel", post(openid::cancel))
        // As Authelia's, for apps that sign in without a web page.
        .route("/api/state", get(api::state))
        .route("/api/configuration", get(api::ways))
        .route("/api/user/info", get(api::person).post(api::person))
        .route("/api/firstfactor", post(api::password))
        .route("/api/firstfactor/passkey", get(api::passkey_ask).post(api::passkey))
        .route("/api/secondfactor/webauthn", get(api::key_ask).post(api::key))
        .route("/api/secondfactor/totp", post(api::code))
        .route("/api/logout", post(api::logout))
        .route("/refused", get(accounts::refused))
        .route("/api/authz/auth-request", get(door::authz))
        .route("/everywhere", get(me::everywhere_page).post(me::everywhere))
        .route("/leave", get(me::leave_page).post(me::leave))
        .route("/keys/name", get(me::key_name_page).post(me::key_name))
        .route("/health", get(door::health))
        .fallback(enter::nowhere)
        .layer(DefaultBodyLimit::max(32 * 1024))
        .layer(axum::middleware::from_fn(in_time))
        .with_state(app)
}

/// Whoever sends their form this slowly is not waited for. What was begun in the database ends anyway.
pub async fn in_time(r: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let answer = tokio::time::timeout(std::time::Duration::from_secs(30), next.run(r));
    answer
        .await
        .unwrap_or_else(|_| StatusCode::REQUEST_TIMEOUT.into_response())
}

pub fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
