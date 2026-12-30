// SPDX-License-Identifier: AGPL-3.0-or-later
//! App tokens: their pages, and nginx's question about a request that carries one.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Form, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rules::{Answer, Ask, Proof};
use store::Transaction;
use tokens::{Limits, No};
use web::sign::{Sorry, sorry};
use web::tokens::{self as pages, Making};

use crate::answer::{Answered, to};
use crate::app::{Shared, now};
use crate::door::{split, tell_who};
use crate::enter::nowhere;
use crate::letters::Event;
use crate::me::{Me, OPEN, SEND, prove_first};
use crate::visitor;
use crate::visitor::Sent;

type Peer = ConnectInfo<SocketAddr>;

/// Making and seeing tokens takes a second factor in this session: a token stands for both.
fn both(m: &Me) -> Option<Response> {
    m.s.second_at.is_none().then(|| m.v.app.second_for("/tokens"))
}

pub async fn list(m: Me) -> Answered {
    if !m.tokens() {
        return nowhere(m.v).await;
    }
    let a = &m.v.app;
    if let Some(r) = both(&m) {
        return Ok(r);
    }
    let (person, now) = (m.s.person.clone(), m.v.now);
    let all = a.store.change(move |t| tokens::of(t, &person, now)).await?;
    let all = all.into_iter().map(|k| pages::Token {
        id: k.id,
        name: k.name,
        opens: k.limits.hosts.join(", "),
        paths: k.limits.paths.join(", "),
        read_only: k.limits.read_only,
        home_only: k.limits.home_only,
        basic: k.limits.basic,
        used: k.used,
        until: k.until,
    });
    m.v.ok(pages::list(&m.v.look, &all.collect::<Vec<_>>()))
}

pub async fn new_page(m: Me) -> Answered {
    if !m.tokens() {
        return nowhere(m.v).await;
    }
    match both(&m) {
        Some(r) => Ok(r),
        None if !m.fresh(OPEN) => Ok(prove_first("/tokens/new")),
        None => m.v.ok(pages::new(&m.v.look, &Making::default(), None)),
    }
}

pub async fn new(m: Me, Form(f): Form<Sent>) -> Answered {
    if !m.tokens() {
        return nowhere(m.v).await;
    }
    let a = &m.v.app;
    if let Some(r) = both(&m) {
        return Ok(r);
    }
    if !m.fresh(SEND) {
        return Ok(prove_first("/tokens/new"));
    }
    let t = |en, es| m.v.look.lang.t(en, es);
    let on = |n: &str| f.rest.contains_key(n);
    let typed = |n: &str| f.rest.get(n).cloned().unwrap_or_default();
    let making = Making {
        name: f.name.clone(),
        hosts: typed("hosts"),
        paths: typed("paths"),
        read_only: on("read_only"),
        home_only: on("home_only"),
        basic: on("basic"),
        identity: on("identity"),
        days: f.days.clone(),
    };
    let again = |say| {
        Ok(m.v.page(StatusCode::FORBIDDEN, pages::new(&m.v.look, &making, Some(say))))
    };
    if !m.v.good(&f) {
        return again(sorry(&m.v.look, Sorry::Stale));
    }
    let words = |s: &str| s.split_whitespace().map(String::from).collect();
    let limits = Limits {
        hosts: words(&making.hosts),
        paths: words(&making.paths),
        read_only: making.read_only,
        home_only: making.home_only,
        basic: making.basic,
        identity: making.identity,
    };
    // Only sites this person can open at all. Each request is asked about again.
    let refused = limits.hosts.iter().any(|host| {
        let host = host.to_ascii_lowercase().replacen("*.", "x.", 1);
        let may = |path: &str| a.may(Some(&m.s), &host, path, "GET", m.v.ip) == Answer::Open;
        !(if limits.paths.is_empty() {
            may("/")
        } else {
            limits.paths.iter().all(|p| may(p))
        })
    });
    let days = f.days.parse().unwrap_or(0);
    let (act, name) = (m.v.act(), f.name.clone());
    let work = move |t: &Transaction| {
        act.still(t)?;
        let text = tokens::make(t, &act.who, &name, &limits, days, &act.place, act.now)?;
        // After what is written wrongly, which `make` finds.
        if refused {
            return Err(No::Host.into());
        }
        act.warn(t, &act.who, Event::NewToken)?;
        Ok(text)
    };
    match a.store.change(work).await {
        Ok(text) => m.v.ok(pages::made(&m.v.look, &making, &text)),
        Err(e) => match e.downcast_ref::<No>() {
            None => Err(e.into()),
            Some(No::Host) => again(t(
                "You cannot open one of those sites yourself.",
                "Tú no puedes abrir uno de esos sitios.",
            )),
            Some(No::BadHost) => again(t(
                "A site looks like files.example.org.",
                "Un sitio es algo como files.example.org.",
            )),
            Some(No::BadPath) => again(t(
                "A path starts with / and has no .. or %.",
                "Una ruta empieza por / y no lleva .. ni %.",
            )),
            Some(No::TooMany) => again(t(
                "You have too many. Revoke some first.",
                "Tienes demasiadas. Anula alguna antes.",
            )),
            Some(_) => again(t(
                "Something in the form is not right.",
                "Algo del formulario no es correcto.",
            )),
        },
    }
}

pub async fn revoke(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if m.v.good(&f) {
        let act = m.v.act();
        let work = move |t: &store::Transaction| {
            act.still(t)?;
            tokens::revoke(t, &act.who, &f.id, &act.place, act.now)
        };
        a.store.change(work).await?;
    }
    Ok(to("/tokens"))
}

/// `Basic token:lk_…`, or the header of its own.
fn sent(h: &HeaderMap) -> Option<(String, bool)> {
    let own = |n: &str| h.get(n).and_then(|v| v.to_str().ok());
    if let Some(t) = own("x-latchkey-token").or(own("x-porter-token")) {
        return Some((t.trim().into(), false));
    }
    let (kind, value) = own("authorization")?.trim().split_once(' ')?;
    let text = String::from_utf8(STANDARD.decode(value.trim()).ok()?).ok()?;
    let (name, token) = text.split_once(':')?;
    (kind.eq_ignore_ascii_case("basic") && name == "token").then(|| (token.into(), true))
}

/// 204: in. 401: no such token. 403: not for this. Anything unclear is one of the last two.
pub async fn verify(State(a): State<Shared>, ConnectInfo(p): Peer, h: HeaderMap) -> Answered {
    let one = |n: &str| visitor::only(&h, n);
    let question = (
        visitor::address(p, &h, &a.cfg.proxies),
        one("x-original-url").and_then(split),
        one("x-original-method"),
    );
    let (Some(ip), Some((host, path)), Some(method)) = question else {
        return Ok(StatusCode::FORBIDDEN.into_response());
    };
    let no = |status: StatusCode, why: No| {
        tracing::warn!(%ip, %host, ?why, "token refused");
        Ok(status.into_response())
    };
    let Some((text, as_password)) = sent(&h) else {
        return no(StatusCode::UNAUTHORIZED, No::Unknown);
    };
    let now = now();
    let work = move |t: &Transaction| {
        Ok(match tokens::find(t, &text, as_password, now)? {
            Ok(k) => people::get(t, &k.person)?.map(|p| (k, p)).ok_or(No::Unknown),
            Err(why) => Err(why),
        })
    };
    let (token, person) = match a.store.change(work).await? {
        Ok(x) => x,
        Err(why) => return no(StatusCode::UNAUTHORIZED, why),
    };
    // Decided at each use, so it works again once they are back in such a group. Nobody is guessing here: another
    // line in the log than for a refused token, or a phone that keeps trying would get its whole address banned.
    if !a.cfg.has_tokens(&person.groups) {
        tracing::info!(%ip, %host, person = %person.id, "a token of somebody tokens are not for");
        return Ok(StatusCode::FORBIDDEN.into_response());
    }
    let (raw, query) = path.split_once('?').unwrap_or((path, ""));
    let Some(clean) = rules::clean_path(path) else {
        return no(StatusCode::FORBIDDEN, No::Odd);
    };
    let clean_path = clean.split('?').next().unwrap_or_default();
    let overrides = ["x-http-method-override", "x-http-method", "x-method-override"];
    let overrides = overrides
        .iter()
        .flat_map(|n| h.get_all(*n))
        .filter_map(|v| v.to_str().ok());
    for method in &tokens::methods(method, overrides, query) {
        let ask = tokens::Ask {
            host: &host,
            raw_path: raw,
            clean_path,
            method,
            at_home: a.cfg.at_home(ip),
        };
        if let Err(why) = tokens::allows(&token.limits, &ask) {
            return no(StatusCode::FORBIDDEN, why);
        }
        let ask = Ask {
            user: Some(a.called(&person.name, person.configured)),
            groups: person.groups.that_open(),
            host: &host,
            path_query: &clean,
            method,
            ip,
        };
        // It was made with both factors, and stands for them.
        if a.rules.answer(&ask, Proof::Two) != Answer::Open {
            return no(StatusCode::FORBIDDEN, No::Host);
        }
    }
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if token.limits.identity {
        tell_who(&mut r, &person)?;
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn how_a_token_comes() {
        let with = |k: &'static str, v: &str| {
            let mut h = HeaderMap::new();
            h.insert(k, v.parse().unwrap());
            sent(&h)
        };
        assert_eq!(with("x-latchkey-token", " lk_x "), Some(("lk_x".into(), false)));
        let basic = |s: &str| format!("Basic {}", STANDARD.encode(s));
        assert_eq!(with("authorization", &basic("token:lk_x")), Some(("lk_x".into(), true)));
        assert_eq!(with("authorization", &basic("ana:lk_x")), None);
        assert_eq!(with("authorization", "Bearer lk_x"), None);
    }
}
