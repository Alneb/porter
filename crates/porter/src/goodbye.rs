// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tells apps that somebody was signed out everywhere (OpenID Connect Back-Channel Logout). Written down
//! together with the change, so that an app that is down just then hears of it a little later.

use std::time::Duration;

use anyhow::{Result, bail};
use axum::http::{Method, header};
use jellyfin::call::Neighbour;
use serde_json::json;
use store::{OptionalExtension, Transaction, params};

use crate::app::{App, Shared, now};

/// A minute later each time. Later still would only end a new sign-in.
const TRIES: i64 = 3;

struct Waiting {
    person: String,
    tries: i64,
    /// The apps that did not answer the last time. One that did is not told again: that would end a new sign-in.
    missed: Option<Vec<String>>,
}

fn take(t: &Transaction, now: i64) -> Result<Option<Waiting>> {
    let q = "UPDATE goodbyes SET tries = tries + 1, next = ?1 + 60
             WHERE person = (SELECT person FROM goodbyes WHERE next <= ?1 LIMIT 1)
             RETURNING person, tries, missed";
    let read = |r: &store::sqlite::Row<'_>| Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<String>>(2)?));
    let Some((person, tries, missed)) = t.query_row(q, [now], read).optional()? else {
        return Ok(None);
    };
    let missed = missed.map(|m| serde_json::from_str(&m)).transpose()?;
    Ok(Some(Waiting { person, tries, missed }))
}

async fn tell(app: &App, client: &str, url: &str, person: &str) -> Result<()> {
    let Some(apps) = &app.openid else { return Ok(()) };
    let now = now();
    let claims = json!({
        "iss": app.cfg.origin, "sub": person, "aud": client, "iat": now, "exp": now + 120, "jti": store::new_id()?,
        "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
    });
    let body = format!("logout_token={}", apps.key.sign("logout+jwt", &claims)?);
    let form = [(header::CONTENT_TYPE, "application/x-www-form-urlencoded")];
    let at = Neighbour::new("logout", url)?;
    // `Neighbour` takes a last slash away, and some apps insist on theirs.
    let end = if url.ends_with('/') { "/" } else { "" };
    let (status, _) = at.send(Method::POST, end, &form, Some(body)).await?;
    if !status.is_success() {
        bail!("it answered {status}");
    }
    Ok(())
}

/// `false`: nobody is waiting.
pub async fn next(app: &App) -> Result<bool> {
    let at = now();
    let Some(Waiting { person, tries, missed }) = app.store.change(move |t| take(t, at)).await? else {
        return Ok(false);
    };
    let mut still = Vec::new();
    let apps = app.openid.iter().flat_map(|o| &o.clients);
    let apps = apps.filter(|c| missed.as_ref().is_none_or(|m| m.contains(&c.id)));
    for (c, url) in apps.filter_map(|c| Some((c, c.logout.as_ref()?))) {
        if let Err(e) = tell(app, &c.id, url, &person).await {
            still.push(c.id.clone());
            tracing::warn!("telling {} about a sign-out, try {tries} of {TRIES}: {e:#}", c.id);
        }
    }
    // Signed out again meanwhile: that starts anew, with `tries` at 0.
    let work = move |t: &Transaction| {
        if still.is_empty() || tries >= TRIES {
            let q = "DELETE FROM goodbyes WHERE person = ?1 AND tries = ?2";
            t.execute(q, params![person, tries])?;
        } else {
            let q = "UPDATE goodbyes SET missed = ?3 WHERE person = ?1 AND tries = ?2";
            t.execute(q, params![person, tries, serde_json::to_string(&still)?])?;
        }
        Ok(())
    };
    app.store.change(work).await?;
    Ok(true)
}

pub async fn run(app: Shared) {
    loop {
        match next(&app).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => tracing::error!("telling apps about sign-outs: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
