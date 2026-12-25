// SPDX-License-Identifier: AGPL-3.0-or-later
//! What porter's helpers may ask (`porter jellyfin`), on an address of its own that nginx has no way to,
//! and only with their key. A helper that is taken over learns who may use its app, sees the passwords typed
//! into it, and can try others under the same limits as anybody; it gets no session and no page.

use std::sync::Arc;

use ::inside::{Accounts, AskPassword, Ended, Gone, How, KEY, NewDevice, Person};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use people::gone::{self as removed, Said};
use serde::Serialize;
use serde::de::DeserializeOwned;
use signin::password::Checked;
use signin::tries;
use store::groups::Groups;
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
        .route("/inside/gone", get(gone).post(ended))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(Inside { app, groups, key })
}

impl Inside {
    fn concerns(&self, groups: &Groups) -> bool {
        groups.that_open().iter().any(|g| self.groups.contains(g))
    }

    fn read<T: DeserializeOwned>(&self, h: &HeaderMap, body: &Bytes) -> Option<T> {
        serde_json::from_slice(body).ok().filter(|_| has_key(h, &self.key))
    }

    /// The apps that whoever asks answers for. `None`: no key of ours.
    fn apps(&self, h: &HeaderMap) -> Option<Vec<String>> {
        if has_key(h, &self.key) {
            return Some(self.app.its_app().into_iter().collect());
        }
        let it = self.app.helpers.iter().find(|(key, _)| has_key(h, key))?;
        Some(it.1.clone())
    }
}

fn has_key(h: &HeaderMap, key: &str) -> bool {
    let given = h.get(KEY).map(|k| k.as_bytes()).unwrap_or_default();
    store::hash_bytes(given)
        .ct_eq(&store::hash_bytes(key.as_bytes()))
        .into()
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
        groups: p.groups.that_open().to_vec(),
    });
    say(&all.collect::<Vec<_>>())
}

async fn password(State(i): State<Inside>, h: HeaderMap, body: Bytes) -> Answered {
    let Some(q) = i.read::<AskPassword>(&h, &body) else {
        return Ok(no());
    };
    let (a, now, ip) = (&i.app, now(), q.ip.to_canonical());
    let name = q.name.trim().to_lowercase();
    // A count of its own beside the browsers': what an app says of itself is easier to know than a cookie.
    let counted = if q.known {
        format!("{name}, in an app")
    } else {
        name.clone()
    };
    let taken = counted.clone();
    // As on the sign-in page: counted first, per address and per account.
    let (me, known) = (i.clone(), q.known);
    let looked = a.store.change(move |t| {
        let allowed = tries::take(t, ip, &taken, known, now)?;
        let Some(n) = people::named(t, &name)? else {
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
            tries::give_back(t, ip, &counted, known)?;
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

async fn gone(State(i): State<Inside>, h: HeaderMap) -> Answered {
    let Some(apps) = i.apps(&h) else {
        return Ok(no());
    };
    let all = i.app.store.change(removed::all).await?;
    let all = all.into_iter().filter_map(|g| {
        let theirs = i.app.followers_of(&g.held);
        let open = apps.iter().filter(|a| theirs.contains(a) && !g.done_in(a));
        let open: Vec<_> = open.cloned().collect();
        (!open.is_empty()).then_some(Gone {
            id: g.id,
            name: g.name,
            known_as: g.known_as,
            groups: g.groups,
            how: match g.how {
                removed::How::Archive => How::Archive,
                removed::How::Delete => How::Delete,
            },
            at: g.at,
            apps: open,
        })
    });
    say(&all.collect::<Vec<_>>())
}

async fn ended(State(i): State<Inside>, h: HeaderMap, body: Bytes) -> Answered {
    let Some(apps) = i.apps(&h) else {
        return Ok(no());
    };
    let Some(q) = serde_json::from_slice::<Ended>(&body)
        .ok()
        .filter(|q| apps.contains(&q.app))
    else {
        return Ok(no());
    };
    let text = if q.done { q.note } else { q.error }.unwrap_or_default();
    let said = Said {
        app: q.app,
        done: q.done,
        text: text.chars().filter(|c| !c.is_control()).take(200).collect(),
    };
    let how = match q.how {
        How::Archive => removed::How::Archive,
        How::Delete => removed::How::Delete,
    };
    let app = i.app.clone();
    let known = i.app.store.change(move |t| {
        let all = removed::all(t)?;
        let theirs = all.iter().find(|g| g.name == q.name).map(|g| app.followers_of(&g.held));
        // An app they never had was not asked for.
        Ok(theirs.is_some_and(|a| a.contains(&said.app)) && removed::said(t, &q.name, how, &said, now())?)
    });
    say(&known.await?)
}
