// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `porter serve` holds while it runs, and its addresses.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rules::{Answer, Ask, Proof, Rules};
use signin::key::Keys;
use signin::password::Passwords;
use signin::session::Session;
use store::groups::Includes;
use store::{Seal, Store, Transaction};
use url::Url;
use web::encode;
use zeroize::Zeroizing;

use jellyfin::notify::Notifier;

use crate::answer::{asset, to};
use crate::config::{AlwaysBoth, Config};
use crate::visitor::Tokens;
use crate::{about, accounts, api, app_tokens, door, enter, links, mailed, me, openid, owner};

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
    /// Who includes whom, as the database has it too (`follow`).
    pub groups: Includes,
    /// What the helper said last.
    pub accounts: std::sync::Mutex<inside::Accounts>,
    /// The key and the apps of each of `helpers`.
    pub helpers: Vec<(String, Vec<String>)>,
}

pub type Shared = Arc<App>;

impl App {
    /// What the mails say of where they come from.
    pub fn site(&self) -> crate::letters::Site<'_> {
        crate::letters::Site {
            domain: &self.cfg.domain,
            origin: &self.cfg.origin,
        }
    }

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
        Self::with(cfg, store, &key, Passwords::new(2, 16)?)
    }

    /// `key`: the sealing key.
    pub fn with(cfg: Config, store: Store, key: &[u8], passwords: Passwords) -> Result<Shared> {
        let host = Url::parse(&cfg.origin)?;
        let host = host.host_str().context("origin")?.to_string();
        let pass_key = cfg.inside.as_ref().map(|i| ::inside::key(&i.key_file)).transpose()?;
        let helpers = cfg.helpers.iter();
        let helpers = helpers.map(|h| Ok((::inside::key(&h.key_file)?, h.apps.clone())));
        let helpers = helpers.collect::<Result<Vec<_>>>()?;
        let mut keys: Vec<_> = helpers.iter().map(|h| &h.0).chain(&pass_key).collect();
        let all = keys.len();
        keys.sort();
        keys.dedup();
        ensure!(keys.len() == all, "each helper needs a key of its own");
        Ok(Arc::new(App {
            helpers,
            pass_key,
            rules: Rules::parse(&cfg.rules).context("rules")?,
            // As Authelia: keys are made for the address people sign in at.
            keys: Keys::new(&host, &cfg.origin)?,
            tokens: Tokens::new(key)?,
            openid: {
                let read = |o| openid::Apps::new(o, &cfg.always_both);
                cfg.openid.as_ref().map(read).transpose()?
            },
            notify: cfg.notify_url.as_deref().map(Notifier::new).transpose()?,
            accounts: std::sync::Mutex::default(),
            groups: cfg.groups()?,
            cfg,
            store,
            seal: Seal::new(key)?,
            passwords,
        }))
    }

    /// The app of the helper with the first key, once it has said its name. Not one that another helper answers for.
    pub fn its_app(&self) -> Option<String> {
        let said = self.accounts.lock().ok()?.app.clone();
        let taken = self.helpers.iter().any(|h| h.1.contains(&said));
        (!said.is_empty() && !taken).then_some(said)
    }

    /// Apps where a removed person's account is locked or deleted without the owner doing it.
    pub fn followers(&self) -> Vec<String> {
        let all = self.helpers.iter().flat_map(|h| h.1.clone());
        all.chain(self.its_app()).collect()
    }

    /// Of these, the ones somebody could open at some time, by all the groups they ever had. The helper may go by the
    /// name, and in another app that can be somebody else.
    pub fn followers_of(&self, held: &BTreeSet<String>) -> Vec<String> {
        let gate = self.its_app();
        // The gate knows whoever is in one of its groups, whatever the pages call the app.
        let its = self.cfg.inside.iter().flat_map(|i| &i.groups).any(|g| held.contains(g));
        let mut all = self.followers();
        all.retain(|app| self.cfg.opened_by(app).any(|g| held.contains(g)) || its && gate.as_ref() == Some(app));
        all
    }

    /// The people in the configuration, before anybody is let in.
    pub async fn follow(&self) -> Result<()> {
        let all = self.cfg.listed()?;
        let groups = self.groups.clone();
        let work = move |t: &Transaction| {
            groups.save(t)?;
            people::listed::follow(t, &all, now())?;
            store::groups::hold(t)?;
            // Ticked in the pages once, and gone or renamed in the configuration since.
            let mut q = t.prepare(
                "SELECT g.name, group_concat(p.name, ', ' ORDER BY p.name) FROM groups g JOIN people p ON p.id = g.person
                 WHERE NOT g.listed AND g.name NOT IN (SELECT name FROM gives) GROUP BY g.name",
            )?;
            let old = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(old.collect::<Result<Vec<(String, String)>, _>>()?)
        };
        for app in self.helpers.iter().flat_map(|h| &h.1) {
            if self.cfg.opened_by(app).next().is_none() {
                tracing::warn!("no group in `gives` is for {app:?}, so its helper is never told of anybody");
            }
        }
        for (group, who) in self.store.change(work).await? {
            tracing::warn!("the group {group:?} is not in `gives` any more, so it opens nothing for {who}");
        }
        Ok(())
    }

    /// The name in the configuration is somebody else's: they took it first (`people::listed`). What is written there
    /// for that name is not for them.
    pub fn mistaken(&self, name: &str, configured: bool) -> bool {
        !configured && self.cfg.people.iter().any(|p| p.name == name)
    }

    /// Whom a rule by name means.
    pub fn called<'a>(&self, name: &'a str, configured: bool) -> &'a str {
        if self.mistaken(name, configured) { "" } else { name }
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
                user: s.map(|s| self.called(&s.name, s.configured)),
                groups,
                host,
                path_query: &path,
                method,
                ip,
            };
            self.rules.answer(&ask, proof)
        };
        let said = answer(s.map_or(&[], |s| s.groups.that_open()), proof);
        // Nothing eases such an app, a rule neither. What anybody may open there without signing in stays open.
        if proof == Proof::One
            && self
                .cfg
                .always_both_sites()
                .iter()
                .any(|h| h.eq_ignore_ascii_case(host))
        {
            let groups = s.map_or(&[][..], |s| s.groups.that_open());
            let enough = said == Answer::Open && answer(groups, Proof::None) != Answer::Open;
            return if enough { Answer::SecondFactor } else { said };
        }
        let Some(s) = s.filter(|s| said == Answer::SecondFactor && !s.groups.eased().is_empty()) else {
            return said;
        };
        // Only what these groups alone open: a rule for everybody, or for a group they have from the
        // configuration, asks for both as before.
        let opens = |groups: &[String]| answer(groups, Proof::Two) == Answer::Open;
        if opens(s.groups.eased()) && !opens(s.groups.strict()) {
            Answer::Open
        } else {
            said
        }
    }

    fn clients_for<'a>(&'a self, group: &'a str) -> impl Iterator<Item = &'a oidc::Client> {
        let all = self.openid.iter().flat_map(|o| &o.clients);
        all.filter(move |c| c.opens.iter().any(|o| o.group == group))
    }

    /// Whether anything this group opens asks for both factors, and would do with a password if the owner says so.
    pub fn may_ease(&self, group: &str) -> bool {
        let all = self.clients_for(group).filter(|c| !c.always_both);
        let mut opens = all.flat_map(|c| &c.opens);
        self.rules.both(group, &self.cfg.always_both_sites()) || opens.any(|o| o.group == group && o.both)
    }

    /// What this group opens that asks for both whatever the owner says, as the pages call it.
    pub fn always_both(&self, group: &str) -> Vec<String> {
        let its = |b: &&AlwaysBoth| {
            self.clients_for(group).any(|c| b.clients.contains(&c.id))
                || b.sites.iter().any(|h| self.rules.reaches(group, h))
        };
        let all = self.cfg.always_both.iter().filter(its);
        all.map(|b| b.app.clone()).collect()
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
        let ours = ["/app", "/people"];
        let ours = ours.contains(&u.path()) || me::MAILED.contains(&u.path());
        if ours && u.origin().ascii_serialization() == self.cfg.origin {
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
        .route("/mailed", get(mailed::page).post(mailed::give))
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
        .route("/people/gone", get(owner::gone_page).post(owner::gone))
        .route("/people/sign-out", post(owner::sign_out))
        .route("/people/new-password", post(owner::new_password))
        .route("/people/lost-key", post(owner::lost_key))
        .route("/about", get(about::mine).post(about::mine_save))
        .route("/email", get(about::email).post(about::email_save))
        .route("/email/backup", get(about::backup).post(about::backup_add))
        .route("/email/backup/remove", post(about::backup_remove))
        .route("/codes", get(about::codes).post(about::codes_on))
        .route("/codes/remove", post(about::codes_off))
        .route("/touch", get(about::touch).post(about::touch_on))
        .route("/touch/remove", post(about::touch_off))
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
        .route("/tokens/renew", get(app_tokens::renew_page).post(app_tokens::renew))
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
