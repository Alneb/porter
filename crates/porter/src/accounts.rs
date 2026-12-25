// SPDX-License-Identifier: AGPL-3.0-or-later
//! The accounts of one browser: switching, forgetting, signing out.

use std::net::IpAddr;

use anyhow::Result;
use axum::extract::{Form, Query, RawQuery};
use axum::http::StatusCode;
use signin::key;
use signin::session::{self, Session};
use store::{Kind, OptionalExtension, Transaction, note};
use web::encode;
use web::sign::{self, Account, Asks, Sorry};

use crate::answer::{Answered, forget_cookies, json, no, to, to_signin};
use crate::app::App;
use crate::enter::{has, key_failed, pin_right};
use crate::visitor::{Asked, Sent, Visit};

/// What switching to this account asks for, from here (docs/SWITCHING.md).
pub fn asks(a: &App, t: &Transaction, s: &Session, ip: IpAddr, now: i64) -> Result<(Asks, Option<String>)> {
    let set = &a.cfg.switching;
    if set.always_key.contains(&s.name) {
        // Counted from the proof itself: switching without one does not make it last longer.
        let lately = s.second_at.is_some_and(|at| now - at < set.remember);
        return Ok((if lately { Asks::Nothing } else { Asks::Key }, None));
    }
    let q = "SELECT ask, pin, not_home FROM switching WHERE person = ?1";
    let row: Option<(String, Option<String>, bool)> = t
        .query_row(q, [&s.person], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    Ok(match row {
        Some((_, _, true)) if a.cfg.at_home(ip) => (Asks::Nothing, None),
        Some((ask, pin, _)) if ask == "pin" => (Asks::Pin, pin),
        Some((ask, _, _)) if ask == "key" => (Asks::Key, None),
        _ => (Asks::Nothing, None),
    })
}

pub struct Other {
    pub account: Account,
    pub session: Session,
    pub pin: Option<String>,
}

pub async fn all_accounts(v: &Visit) -> Result<Vec<Other>> {
    let Some(main) = v.main.clone() else {
        return Ok(Vec::new());
    };
    let (a, now, ip) = (v.app.clone(), v.now, v.ip);
    let current = v.session.as_ref().map(|s| s.id.clone());
    let work = move |t: &Transaction| {
        let all = session::accounts(t, &main, now)?.into_iter().map(|s| {
            let (asks, pin) = asks(&a, t, &s, ip, now)?;
            let account = Account {
                id: s.id.clone(),
                name: s.name.clone(),
                in_use: current.as_ref() == Some(&s.id),
                asks,
                days_left: (s.until - now) / store::DAY,
            };
            Ok(Other {
                account,
                session: s,
                pin,
            })
        });
        all.collect()
    };
    v.app.store.change(work).await
}

pub async fn accounts_page(v: Visit, Query(q): Query<Asked>) -> Answered {
    let all: Vec<Account> = all_accounts(&v).await?.into_iter().map(|o| o.account).collect();
    if all.is_empty() {
        return Ok(to_signin(&q.rd));
    }
    let (_, rd) = v.wants(&q.rd);
    v.ok(sign::accounts(&v.look, &rd, &all))
}

pub async fn one_account(v: &Visit, id: &str) -> Result<Option<Other>> {
    Ok(all_accounts(v).await?.into_iter().find(|o| o.account.id == id))
}

pub async fn prove_page(v: Visit, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/accounts/prove?id={}&rd={}", encode(&q.id), encode(&q.rd)));
    let (_, rd) = v.wants(&q.rd);
    let Some(o) = one_account(&v, &q.id).await? else {
        return Ok(to("/accounts"));
    };
    let (_, keys) = has(&v.app, &o.session.person).await?;
    v.ok(sign::prove(&v.look, &rd, &o.account, !keys.is_empty(), None))
}

pub async fn switched(v: &Visit, o: &Other, rd: &str, answer: Option<key::Answer>) -> Answered {
    let Some(main) = v.main.clone() else {
        return Ok(to("/signin"));
    };
    let (now, place, s) = (v.now, v.place(), o.session.clone());
    let done = v.app.store.change(move |t| {
        if let Some(a) = &answer
            && !key::used(t, &s.person, a, now)?
        {
            return Ok(None);
        }
        note(t, now, &s.person, Kind::SignIn, "switched to", &place)?;
        session::switch(t, &main, &s.id, answer.is_some(), now)
    });
    match done.await? {
        Some(c) => v.let_in(&c, rd).await,
        None => Ok(to("/accounts")),
    }
}

pub async fn switch(v: Visit, Form(mut f): Form<Sent>) -> Answered {
    let v = v.at("/accounts");
    let a = &v.app;
    if !v.good(&f) {
        return Ok(to("/accounts"));
    }
    let Some(o) = one_account(&v, &f.id).await? else {
        return Ok(to("/accounts"));
    };
    let again = |say| {
        Ok(v.page(
            StatusCode::FORBIDDEN,
            sign::prove(&v.look, &v.wants(&f.rd).1, &o.account, true, Some(say)),
        ))
    };
    match o.account.asks {
        Asks::Nothing => {}
        Asks::Key => return again(Sorry::Key),
        Asks::Pin => {
            let given = std::mem::take(&mut f.pin);
            if let Err(say) = pin_right(a, &o.session.person, o.pin.clone(), given, &v.place()).await? {
                return again(say);
            }
        }
    }
    switched(&v, &o, &f.rd, None).await
}

pub async fn switch_key_ask(v: Visit, Query(q): Query<Asked>, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/accounts");
    let a = &v.app;
    let (true, Some(o)) = (v.good(&f), one_account(&v, &q.id).await?) else {
        return Ok(no());
    };
    let (_, keys) = has(a, &o.session.person).await?;
    Ok(json(a.keys.ask_second(&v.browser, &o.session.person, &keys, v.now)?))
}

pub async fn switch_key(v: Visit, Query(q): Query<Asked>, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/accounts");
    let a = &v.app;
    let (true, Some(o)) = (v.good(&f), one_account(&v, &q.id).await?) else {
        return Ok(to("/accounts"));
    };
    match a
        .keys
        .answer_second(&f.prompt, &v.browser, &o.session.person, &f.answer, v.now)
    {
        Ok(answer) => switched(&v, &o, &f.rd, Some(answer)).await,
        Err(e) => {
            key_failed(&v, &e).await?;
            let (_, rd) = v.wants(&f.rd);
            Ok(v.page(
                StatusCode::FORBIDDEN,
                sign::prove(&v.look, &rd, &o.account, true, Some(Sorry::Key)),
            ))
        }
    }
}

pub async fn forget(v: Visit, Form(f): Form<Sent>) -> Answered {
    let v = v.at("/accounts");
    let a = &v.app;
    // Only one that this browser holds.
    if let (true, Some(o)) = (v.good(&f), one_account(&v, &f.id).await?) {
        a.store
            .change(move |t| session::end(t, &o.session.person, &o.session.id))
            .await?;
    }
    Ok(to("/accounts"))
}

/// Where Authelia's `/logout` was: apps and bookmarks lead here. It only asks, or any site could sign people out.
pub async fn logout(v: Visit) -> Answered {
    let v = v.at("/logout");
    if v.main.is_none() {
        return Ok(to("/signin"));
    }
    v.ok(sign::signout(&v.look, false))
}

pub async fn signout(v: Visit, Form(f): Form<Sent>) -> Answered {
    let a = &v.app;
    if v.session.is_some() && !v.good(&f) {
        // From an old page. Said, or they would leave believing they are out.
        return Ok(v.show(true, sign::signout(&v.look, true)));
    }
    let mut r = to("/signin");
    if let Some(main) = v.main.clone().filter(|_| v.good(&f)) {
        a.store.change(move |t| session::end_browser(t, &main)).await?;
        forget_cookies(&mut r, &a.cfg.domain);
    }
    Ok(r)
}

/// nginx cannot encode an address, so everything after `rd=` is taken for it, with its own `&`.
pub async fn refused(v: Visit, RawQuery(q): RawQuery) -> Answered {
    let q = q.unwrap_or_default();
    let raw = q.strip_prefix("rd=").unwrap_or_default();
    let rd = if raw.starts_with("https://") {
        raw.into()
    } else {
        let one = raw.split('&').next().unwrap_or_default();
        rules::percent_decode(one).unwrap_or_default()
    };
    let v = v.at(format!("/refused?rd={}", encode(&rd)));
    let (site, rd) = v.wants(&rd);
    let page = sign::refused(&v.look, site.as_deref().unwrap_or("?"), &rd);
    Ok(v.page(StatusCode::FORBIDDEN, page))
}
