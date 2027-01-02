// SPDX-License-Identifier: AGPL-3.0-or-later
//! "My account". Ways to sign in are shown and changed only soon after a proof: the strongest this
//! person has, so a stolen password alone never removes a key (docs/SECURITY.md, 4 and 16).

use anyhow::Result;
use axum::extract::{Form, FromRequestParts, Query};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use signin::password::Checked;
use signin::session::Cookies;
use signin::{key, mailed, session, touch, tries};
use store::{DAY, Kind, OptionalExtension, Transaction, params};
use web::me::{self, Device, Say};
use web::sign::{Asks, Sorry};
use web::{Tab, encode};

use crate::answer::{Answered, Broke, json, no, to, to_signin};
use crate::app::Shared;
use crate::enter::{blocked, has, refused, second_by_code, second_by_key};
use crate::letters::Event;
use crate::owner::is_guest;
use crate::visitor::{Asked, Sent, Visit};

/// Opening the page needs a proof this recent, and its forms a little less: time to fill them in.
/// What an owner does to other people needs one as recent as `OPEN` when it is sent: nothing filled in is lost there.
pub const OPEN: i64 = 5 * 60;
pub const SEND: i64 = 15 * 60;

/// Pages a mail leads to: whoever has to sign in first comes back to them.
pub const MAILED: [&str; 2] = ["/tokens", "/tokens/renew"];

pub struct Me {
    pub v: Visit,
    pub s: session::Session,
    pub main: String,
    pub code: bool,
    pub keys: Vec<key::Key>,
}

impl FromRequestParts<Shared> for Me {
    type Rejection = Response;

    /// Whoever is not signed in goes to do that.
    async fn from_request_parts(r: &mut Parts, a: &Shared) -> Result<Self, Response> {
        let mut v = Visit::from_request_parts(r, a).await.map_err(Broke::into_response)?;
        let (Some(s), Some(main)) = (v.session.clone(), v.main.clone()) else {
            return Err(if r.method == Method::GET && MAILED.contains(&r.uri.path()) {
                to_signin(&format!("{}{}", a.cfg.origin, r.uri))
            } else {
                to("/signin")
            });
        };
        v.look.tab = Some(Tab::Me);
        let (who, lang) = (s.person.clone(), v.look.lang.code());
        let spoke = a.store.change(move |t| people::speaks(t, &who, lang)).await;
        spoke.map_err(|e| Broke::from(e).into_response())?;
        let (code, keys) = has(a, &s.person).await.map_err(|e| Broke::from(e).into_response())?;
        Ok(Me { v, s, main, code, keys })
    }
}

impl Me {
    pub fn at(mut self, here: impl Into<String>) -> Self {
        self.v = self.v.at(here);
        self
    }

    /// Lately proved, with a second factor if there is one.
    pub fn fresh(&self, within: i64) -> bool {
        let strong = self.code || !self.keys.is_empty();
        let mut s = self.s.clone();
        if strong {
            let Some(at) = s.second_at else { return false };
            s.first_at = at;
        }
        s.fresh(self.v.now, within)
    }

    /// May they set up a second factor? Without one already that needs more than the password, which may be
    /// stolen: being at home, having chosen it with a link in the last day, or a code from their mailbox.
    pub async fn may_add(&self) -> Result<bool> {
        if self.code || !self.keys.is_empty() || self.v.app.cfg.at_home(self.v.ip) {
            return Ok(true);
        }
        let (person, session, now) = (self.s.person.clone(), self.s.id.clone(), self.v.now);
        let work = move |t: &Transaction| {
            let link = people::since_link(t, &person, now)?.is_some_and(|ago| ago < DAY);
            Ok(link || mailed::given(t, &session, now)?)
        };
        self.v.app.store.change(work).await
    }

    /// Are app tokens for them? Whom they are not for sees nothing of them.
    pub fn tokens(&self) -> bool {
        self.v.app.cfg.has_tokens(&self.s.groups)
    }

    pub fn not_here(&self) -> Response {
        let t = |en, es| self.v.look.lang.t(en, es);
        let title = t("Not from here", "Desde aquí no");
        let text = t(
            "With only a password, this works at home, or with a code from your mailbox. Give an email address first, under \"About you\", and confirm it. Or ask whoever invited you.",
            "Solo con contraseña, esto funciona en casa o con un código de tu correo. Pon antes una dirección en «Sobre ti» y confírmala. O pídeselo a quien te invitó.",
        );
        self.v
            .page(StatusCode::FORBIDDEN, web::sign::message(&self.v.look, title, text))
    }

    fn by(&self) -> String {
        self.s.person.clone()
    }
}

pub fn prove_first(then: &str) -> Response {
    to(&format!("/again?rd={}", encode(then)))
}

pub async fn hub(m: Me) -> Answered {
    let a = &m.v.app;
    let (person, now) = (m.by(), m.v.now);
    let n = a.store.change(move |t| Ok(session::of(t, &person, now)?.len())).await?;
    let guest = guest(&m).await?;
    m.v.ok(me::hub(&m.v.look, m.keys.len(), m.code, n, guest, m.tokens()))
}

/// Came with an invite, so may leave; the others are in the configuration.
async fn guest(m: &Me) -> Result<bool> {
    let who = m.by();
    m.v.app.store.change(move |t| Ok(is_guest(t, &who).is_ok())).await
}

/// The apps this person may open: those that will be told, and those that cannot be. An app's own sign-in
/// outlives everything porter knows of it, so whether they are signed in there is anybody's guess.
fn apps(m: &Me) -> (Vec<String>, Vec<String>) {
    let all = m.v.app.openid.iter().flat_map(|o| &o.clients);
    let theirs = all.filter(|c| c.may(&m.s.groups).is_some());
    let (told, stay): (Vec<_>, Vec<_>) = theirs.partition(|c| c.logout.is_some());
    let names = |all: Vec<&oidc::Client>| all.into_iter().map(|c| c.name.clone()).collect();
    (names(told), names(stay))
}

pub async fn everywhere_page(m: Me) -> Answered {
    let (told, stay) = apps(&m);
    m.v.ok(me::everywhere(&m.v.look, &told, &stay))
}

pub async fn everywhere(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if !m.v.good(&f) {
        return Ok(to("/everywhere"));
    }
    let act = m.v.act();
    let work = move |t: &Transaction| {
        act.still(t)?;
        session::end_all(t, &act.who, None, act.now)?;
        act.note(t, Kind::SignIn, "signed out everywhere")
    };
    a.store.change(work).await?;
    // Other accounts in this browser stay.
    Ok(to("/signin"))
}

pub async fn leave_page(m: Me) -> Answered {
    if !guest(&m).await? {
        return Ok(to("/me"));
    }
    if !m.fresh(OPEN) {
        return Ok(prove_first("/leave"));
    }
    m.v.ok(me::leave(&m.v.look))
}

pub async fn leave(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(to("/leave"));
    }
    let act = m.v.act();
    let work = move |t: &Transaction| {
        act.still(t)?;
        is_guest(t, &act.who)?;
        people::leave(t, act.by(), act.now)
    };
    a.store.change(work).await?;
    let t = |en, es| m.v.look.lang.t(en, es);
    let (title, text) = (
        t("Your account is deleted", "Tu cuenta está borrada"),
        t("Thank you for visiting.", "Gracias por tu visita."),
    );
    let look = web::Look {
        who: None,
        tab: None,
        ..m.v.look.clone()
    };
    m.v.ok(web::sign::message(&look, title, text))
}

pub async fn key_name_page(m: Me, Query(q): Query<Asked>) -> Answered {
    match m.keys.iter().find(|k| k.id == q.id) {
        Some(k) => m.v.ok(me::key_name(&m.v.look, &k.id, &k.name)),
        None => Ok(to("/password")),
    }
}

pub async fn key_name(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    let name: String = f.name.trim().chars().filter(|c| !c.is_control()).take(40).collect();
    if m.v.good(&f) && !name.is_empty() {
        let act = m.v.act();
        let work = move |t: &Transaction| {
            act.still(t)?;
            key::rename(t, &act.who, &f.id, &name)
        };
        a.store.change(work).await?;
    }
    Ok(to("/password"))
}

async fn ways(m: &Me, wrong: bool, say: Option<Say>) -> Answered {
    let person = m.by();
    let row = m.v.app.store.change(move |t: &Transaction| {
        let password_at: Option<i64> =
            t.query_row("SELECT password_at FROM people WHERE id = ?1", [&person], |r| r.get(0))?;
        let codes_at: Option<i64> = t
            .query_row("SELECT created FROM codes WHERE person = ?1", [&person], |r| r.get(0))
            .optional()?;
        let sw: Option<(String, bool)> = t
            .query_row(
                "SELECT ask, not_home FROM switching WHERE person = ?1",
                [&person],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok((password_at, codes_at, sw, touch::of(t, &person)?))
    });
    let (password_at, codes_at, sw, touches) = row.await?;
    let (ask, not_home) = sw.unwrap_or(("nothing".into(), true));
    let keys = m.keys.iter().map(|k| me::Key {
        id: k.id.clone(),
        name: k.name.clone(),
        used: k.used,
    });
    let w = me::Ways {
        password_at,
        keys: keys.collect(),
        codes_at,
        touches,
        asks: match &ask[..] {
            "pin" => Asks::Pin,
            "key" => Asks::Key,
            _ => Asks::Nothing,
        },
        not_home,
        may_add: m.may_add().await?,
        by_mail: m.has_mailbox().await?,
        always_key: m.v.app.cfg.switching.always_key.contains(&m.s.name),
        remember: m.v.app.cfg.switching.remember,
    };
    Ok(m.v.show(wrong, me::ways(&m.v.look, &w, say)))
}

pub async fn ways_page(m: Me) -> Answered {
    if !m.fresh(OPEN) {
        return Ok(prove_first("/password"));
    }
    ways(&m, false, None).await
}

pub async fn password_page(m: Me) -> Answered {
    if !m.fresh(OPEN) {
        return Ok(prove_first("/password/new"));
    }
    m.v.ok(me::new_password(&m.v.look, None))
}

pub async fn password(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(prove_first("/password/new"));
    }
    let again = |s| Ok(m.v.page(StatusCode::FORBIDDEN, me::new_password(&m.v.look, Some(s))));
    if !people::good_password(&f.password) {
        return again(Say::Short);
    }
    if *f.password != *f.again {
        return again(Say::Differ);
    }
    let Some(hash) = a.passwords.hash(f.password).await? else {
        return again(Say::Sorry(Sorry::Busy));
    };
    let (act, keep) = (m.v.act(), m.s.id.clone());
    let work = move |t: &Transaction| {
        act.still(t)?;
        people::set_password(t, act.by(), &hash, &keep, act.now)?;
        act.warn(t, &act.who, Event::NewPassword)
    };
    a.store.change(work).await?;
    ways(&m, false, Some(Say::Saved)).await
}

pub async fn key_ask(m: Me, Form(f): Form<Sent>) -> Answered {
    let m = m.at("/password");
    let a = &m.v.app;
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(no());
    }
    if !m.may_add().await? {
        return Ok(m.not_here());
    }
    let (browser, now) = (&m.v.browser, m.v.now);
    Ok(json(a.keys.ask_new(browser, &m.s.person, &m.s.name, &m.keys, now)?))
}

pub async fn key_add(m: Me, Form(f): Form<Sent>) -> Answered {
    let m = m.at("/password");
    let a = &m.v.app;
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(prove_first("/password"));
    }
    if let Some(r) = m.more_for("/password").await? {
        return Ok(r);
    }
    let new = a
        .keys
        .answer_new(&f.prompt, &m.v.browser, &m.s.person, &f.answer, m.v.now);
    let act = m.v.act();
    let name = me::day(&m.v.look, act.now);
    let added = match new {
        Err(e) => Err(e),
        Ok(new) => {
            let work = move |t: &Transaction| {
                act.still(t)?;
                key::add(t, &act.who, &name, &new, act.now)?;
                act.note(t, Kind::Ways, "added a key")?;
                act.warn(t, &act.who, Event::NewKey)
            };
            a.store.change(work).await
        }
    };
    if let Err(e) = added {
        tracing::info!("adding a key: {e:#}");
        return ways(&m, true, Some(Say::Sorry(Sorry::Key))).await;
    }
    Ok(to("/password"))
}

pub async fn key_remove(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(prove_first("/password"));
    }
    let act = m.v.act();
    let work = move |t: &Transaction| {
        act.still(t)?;
        if key::remove(t, &act.who, &f.id)? {
            // An account that asks for a key it does not have could not be switched to.
            t.execute(
                "DELETE FROM switching WHERE person = ?1 AND ask = 'key'
                 AND NOT EXISTS (SELECT 1 FROM keys WHERE person = ?1)",
                [&act.who],
            )?;
            act.note(t, Kind::Ways, "removed a key")?;
            act.warn(t, &act.who, Event::KeyGone)?;
        }
        Ok(())
    };
    a.store.change(work).await?;
    Ok(to("/password"))
}

pub async fn switching(m: Me, Form(f): Form<Sent>) -> Answered {
    let m = m.at("/password");
    let a = &m.v.app;
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(prove_first("/password"));
    }
    let ask = match &f.ask[..] {
        "pin" => "pin",
        "key" if !m.keys.is_empty() => "key",
        "nothing" => "nothing",
        _ => return ways(&m, true, Some(Say::Sorry(Sorry::Key))).await,
    };
    // Left empty: the PIN there is stays.
    let kept = if ask == "pin" && f.pin.is_empty() {
        let who = m.by();
        let old = a.store.change(move |t: &Transaction| {
            let q = "SELECT pin FROM switching WHERE person = ?1 AND ask = 'pin'";
            Ok(t.query_row(q, [&who], |r| r.get::<_, Option<String>>(0))
                .optional()?
                .flatten())
        });
        old.await?
    } else {
        None
    };
    let pin = if kept.is_some() {
        kept
    } else if ask == "pin" {
        if f.pin.chars().count() < 6 {
            return ways(&m, true, Some(Say::Short)).await;
        }
        let Some(hash) = a.passwords.hash(f.pin).await? else {
            return ways(&m, true, Some(Say::Sorry(Sorry::Busy))).await;
        };
        Some(hash)
    } else {
        None
    };
    let (act, not_home) = (m.v.act(), !f.not_home.is_empty());
    let work = move |t: &Transaction| {
        act.still(t)?;
        // The last key may have gone meanwhile, in another tab.
        if ask == "key" && key::of(t, &act.who)?.is_empty() {
            return Ok(false);
        }
        t.execute(
            "INSERT INTO switching (person, ask, pin, not_home) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (person) DO UPDATE SET ask = ?2, pin = ?3, not_home = ?4",
            params![act.who, ask, pin, not_home],
        )?;
        act.note(t, Kind::Ways, &format!("switching to it asks for {ask}"))?;
        Ok(true)
    };
    if !a.store.change(work).await? {
        return ways(&m, true, Some(Say::Sorry(Sorry::Key))).await;
    }
    ways(&m, false, Some(Say::Saved)).await
}

/// Where a fresh proof may lead: nowhere but these.
pub fn then(rd: &str) -> &str {
    let id = rd.strip_prefix("/tokens/renew?id=");
    if id.is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric())) {
        return rd;
    }
    [
        "/password/new",
        "/email",
        "/email/backup",
        "/about",
        "/codes",
        "/touch",
        "/tokens/new",
        "/leave",
    ]
    .into_iter()
    .find(|p| *p == rd)
    .unwrap_or("/password")
}

fn ask_again(m: &Me, rd: &str, say: Option<Say>) -> Response {
    let (key, password) = (!m.keys.is_empty(), !m.code && m.keys.is_empty());
    m.v.show(
        say.is_some(),
        me::again(&m.v.look, then(rd), password, m.code, key, say),
    )
}

pub async fn again_page(m: Me, Query(q): Query<Asked>) -> Answered {
    let m = m.at(format!("/again?rd={}", encode(then(&q.rd))));
    Ok(ask_again(&m, &q.rd, None))
}

fn again_done(m: &Me, got: Result<Option<Cookies>, Sorry>, rd: &str) -> Answered {
    match got {
        Ok(Some(c)) => m.v.proved(&c, then(rd)),
        Ok(None) => Ok(to("/signin")),
        Err(say) => Ok(ask_again(m, rd, Some(Say::Sorry(say)))),
    }
}

pub async fn again(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if !m.v.good(&f) {
        return Ok(ask_again(&m, &f.rd, Some(Say::Sorry(Sorry::Stale))));
    }
    if m.code {
        let got = second_by_code(&m.v, f.code).await?;
        return again_done(&m, got, &f.rd);
    }
    if !m.keys.is_empty() {
        // A password is not enough for somebody with a key.
        return Ok(ask_again(&m, &f.rd, Some(Say::Sorry(Sorry::Key))));
    }
    let (act, main) = (m.v.act(), m.main.clone());
    let (who, now) = (m.by(), m.v.now);
    let place = m.v.place();
    let looked = a.store.change(move |t| {
        let hash: Option<String> = t.query_row("SELECT password FROM people WHERE id = ?1", [&who], |r| r.get(0))?;
        let allowed = tries::take_short(t, &who, now)?;
        if !allowed {
            blocked(t, now, &who, "too many wrong passwords while signed in", &place)?;
        }
        Ok((allowed, hash))
    });
    let (allowed, hash) = looked.await?;
    if !allowed {
        return Ok(ask_again(&m, &f.rd, Some(Say::Sorry(Sorry::TooMany))));
    }
    match a.passwords.check(hash, f.password).await? {
        Checked::Wrong => {
            refused(&m.v.place(), "wrong password");
            return Ok(ask_again(&m, &f.rd, Some(Say::Sorry(Sorry::Wrong))));
        }
        Checked::Busy => return Ok(ask_again(&m, &f.rd, Some(Say::Sorry(Sorry::Busy)))),
        Checked::Right => {}
    }
    let done = a.store.change(move |t| {
        tries::clear_short(t, &act.who)?;
        act.note(t, Kind::SignIn, "gave the password again")?;
        session::again(t, &main, now)
    });
    match done.await? {
        Some(c) => m.v.proved(&c, then(&f.rd)),
        None => Ok(to("/signin")),
    }
}

pub async fn again_key_ask(m: Me, Form(f): Form<Sent>) -> Answered {
    let m = m.at("/again");
    let a = &m.v.app;
    if !m.v.good(&f) || m.keys.is_empty() {
        return Ok(no());
    }
    Ok(json(a.keys.ask_second(&m.v.browser, &m.s.person, &m.keys, m.v.now)?))
}

pub async fn again_key(m: Me, Form(f): Form<Sent>) -> Answered {
    let m = m.at("/again");
    if !m.v.good(&f) {
        return Ok(ask_again(&m, &f.rd, Some(Say::Sorry(Sorry::Stale))));
    }
    let got = second_by_key(&m.v, &f.prompt, &f.answer).await?;
    again_done(&m, got, &f.rd)
}

pub async fn devices(m: Me) -> Answered {
    let a = &m.v.app;
    let (person, now) = (m.by(), m.v.now);
    let all = a.store.change(move |t| session::of(t, &person, now)).await?;
    let all = all.into_iter().map(|s| Device {
        this: s.id == m.s.id,
        id: s.id,
        label: s.label,
        since: s.created,
        seen: s.seen,
    });
    m.v.ok(me::devices(&m.v.look, &all.collect::<Vec<_>>()))
}

pub async fn device_end(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if m.v.good(&f) {
        let act = m.v.act();
        let work = move |t: &Transaction| {
            act.still(t)?;
            if session::end(t, &act.who, &f.id)? {
                act.note(t, Kind::SignIn, "ended a session")?;
            }
            Ok(())
        };
        a.store.change(work).await?;
    }
    Ok(to("/devices"))
}

pub async fn devices_end(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if m.v.good(&f) {
        let (act, keep) = (m.v.act(), m.s.id.clone());
        let work = move |t: &Transaction| {
            act.still(t)?;
            session::end_all(t, &act.who, Some(&keep), act.now)?;
            act.note(t, Kind::SignIn, "ended all other sessions")
        };
        a.store.change(work).await?;
    }
    Ok(to("/devices"))
}
