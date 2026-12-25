// SPDX-License-Identifier: AGPL-3.0-or-later
//! What porter's helpers may ask (`porter jellyfin`), on an address of its own that nginx has no way to,
//! and only with their key. A helper that is taken over learns who may use its app, sees the passwords typed
//! into it, and can try others under the same limits as anybody; it gets no session and no page.

use std::sync::Arc;

use ::inside::{Accounts, AskPassword, KEY, NewDevice, Person};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use serde::Serialize;
use serde::de::DeserializeOwned;
use signin::password::Checked;
use signin::tries;
use store::{Kind, Transaction, note};
use subtle::ConstantTimeEq;
use web::Lang;

use crate::act::Act;
use crate::answer::{Answered, no};
use crate::app::{Shared, now};
use crate::enter::blocked;
use crate::letters::Event;

#[derive(Clone)]
struct Inside {
    app: Shared,
    groups: Arc<Vec<String>>,
    key: Arc<String>,
}

/// `groups`: whoever is in none of them does not exist for the helpers.
pub fn router(app: Shared, key: String, groups: Vec<String>) -> Router {
    let (key, groups) = (Arc::new(key), Arc::new(groups));
    Router::new()
        .route("/inside/people", post(everybody))
        .route("/inside/password", post(password))
        .route("/inside/new-device", post(new_device))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(Inside { app, groups, key })
}

impl Inside {
    fn concerns(&self, groups: &[String]) -> bool {
        groups.iter().any(|g| self.groups.contains(g))
    }

    fn read<T: DeserializeOwned>(&self, h: &HeaderMap, body: &Bytes) -> Option<T> {
        let given = h.get(KEY)?.as_bytes();
        let same = bool::from(store::hash_bytes(given).ct_eq(&store::hash_bytes(self.key.as_bytes())));
        serde_json::from_slice(body).ok().filter(|_| same)
    }
}

fn say(v: &impl Serialize) -> Answered {
    let h = [("content-type", "application/json"), ("cache-control", "no-store")];
    Ok((h, serde_json::to_string(v)?).into_response())
}

async fn everybody(State(i): State<Inside>, h: HeaderMap, body: Bytes) -> Answered {
    let Some(said) = i.read::<Option<Accounts>>(&h, &body) else {
        return Ok(no());
    };
    if let (Some(said), Ok(mut last)) = (said, i.app.accounts.lock()) {
        *last = said;
    }
    let now = now();
    let all = i.app.store.change(people::all).await?;
    let theirs = |p: &people::Person| p.state != people::State::Removed && i.concerns(&p.groups);
    let all = all.into_iter().filter(theirs).map(|p| Person {
        active: p.active(now),
        name: p.name,
        guest: p.guest,
        out_at: p.out_at,
        known_as: p.known_as,
        groups: p.groups,
    });
    say(&all.collect::<Vec<_>>())
}

async fn password(State(i): State<Inside>, h: HeaderMap, body: Bytes) -> Answered {
    let Some(q) = i.read::<AskPassword>(&h, &body) else {
        return Ok(no());
    };
    let (a, now, ip) = (&i.app, now(), q.ip.to_canonical());
    let name = q.name.trim().to_lowercase();
    let typed = name.clone();
    // As on the sign-in page: counted first, per address and per account.
    let me = i.clone();
    let looked = a.store.change(move |t| {
        let allowed = tries::take(t, ip, &typed, false, now)?;
        let Some(n) = people::named(t, &typed)? else {
            return Ok((allowed, None));
        };
        if !allowed {
            blocked(t, now, &n.id, "too many wrong passwords in an app", &ip.to_string())?;
        }
        let theirs = people::get(t, &n.id)?.is_some_and(|p| me.concerns(&p.groups));
        Ok((allowed, theirs.then_some(n)))
    });
    let (allowed, person) = looked.await?;
    if !allowed {
        return say(&false);
    }
    let stored = person.as_ref().and_then(|p| p.password.clone());
    let right = match a.passwords.check(stored, q.password).await? {
        Checked::Right => true,
        Checked::Wrong => false,
        // Not a "wrong": the helper says that it could not ask.
        Checked::Busy => return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response()),
    };
    let work = move |t: &Transaction| match person.filter(|_| right) {
        Some(p) => {
            tries::give_back(t, ip, &name, false)?;
            note(
                t,
                now,
                &p.id,
                Kind::Apps,
                "gave the password in an app",
                &ip.to_string(),
            )
        }
        None => note(
            t,
            now,
            "",
            Kind::Refused,
            "wrong name or password in an app",
            &ip.to_string(),
        ),
    };
    a.store.change(work).await?;
    say(&right)
}

async fn new_device(State(i): State<Inside>, h: HeaderMap, body: Bytes) -> Answered {
    let Some(q) = i.read::<NewDevice>(&h, &body) else {
        return Ok(no());
    };
    let app = i.app.clone();
    let work = move |t: &Transaction| {
        let Some(p) = people::named(t, &q.name)? else {
            return Ok(());
        };
        let spanish = people::about::of(t, &p.id)?
            .get("locale")
            .is_some_and(|l| l.starts_with("es"));
        let lang = if spanish { Lang::Es } else { Lang::En };
        let act = Act {
            app,
            who: p.id,
            session: String::new(),
            place: q.ip.to_string(),
            now: now(),
            lang,
        };
        act.note(t, Kind::SignIn, &format!("signed in to {} on a new device", q.app))?;
        act.warn(t, &act.who, Event::InApp(&q.app))
    };
    i.app.store.change(work).await?;
    say(&())
}
