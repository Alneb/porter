// SPDX-License-Identifier: AGPL-3.0-or-later
//! What happened, told to others: every line of the owner's log goes to the program's own output, where a
//! monitor can read it (docs/CONFIG.md), and the few that need the owner are sent to them as a notice.

use std::time::Duration;

use anyhow::Result;
use store::{OptionalExtension, Transaction};

use crate::app::{App, Shared, now};

pub struct Line {
    pub id: i64,
    pub at: i64,
    pub who: String,
    pub kind: String,
    pub what: String,
    pub place: String,
}

/// The log keeps ids, which never change hands; whoever reads it wants names.
pub fn names(t: &Transaction, text: &str) -> Result<String> {
    let mut q = t.prepare_cached(
        "SELECT name FROM people WHERE id = ?1 UNION ALL SELECT label FROM invites WHERE id = ?1 LIMIT 1",
    )?;
    let words = text.split(' ').map(|w| {
        let id = w.trim_end_matches([':', ',']);
        let name: Option<String> = q.query_row([id], |r| r.get(0)).optional()?;
        Ok(name.map_or_else(|| w.into(), |n| format!("{n}{}", &w[id.len()..])))
    });
    Ok(words.collect::<Result<Vec<String>>>()?.join(" "))
}

/// With names. `rest`: after `SELECT … FROM log`.
pub fn lines(t: &Transaction, rest: &str, with: impl store::sqlite::Params) -> Result<Vec<Line>> {
    let mut q = t.prepare(&format!("SELECT id, at, who, kind, what, place FROM log {rest}"))?;
    let all = q.query_map(with, |r| {
        Ok(Line {
            id: r.get(0)?,
            at: r.get(1)?,
            who: r.get(2)?,
            kind: r.get(3)?,
            what: r.get(4)?,
            place: r.get(5)?,
        })
    })?;
    let mut all = all.collect::<Result<Vec<_>, _>>()?;
    for l in &mut all {
        l.who = names(t, &l.who)?;
        l.what = names(t, &l.what)?;
    }
    Ok(all)
}

/// `false`: nothing new.
pub async fn next(app: &App) -> Result<bool> {
    let new = app.store.change(|t| {
        let new = lines(t, "WHERE told = 0 ORDER BY id LIMIT 200", [])?;
        if let Some(last) = new.last() {
            t.execute("UPDATE log SET told = 1 WHERE told = 0 AND id <= ?1", [last.id])?;
        }
        Ok(new)
    });
    let new = new.await?;
    for l in &new {
        let ip = if l.place.is_empty() { "-" } else { &l.place };
        tracing::info!(target: "porter", who = ?l.who, %ip, kind = %l.kind, what = ?l.what, "event");
    }
    Ok(!new.is_empty())
}

/// The oldest notice to the owner that nobody has taken yet. `false`: none. An hour later it is old news.
pub async fn ring(app: &App) -> Result<bool> {
    let Some(n) = &app.notify else { return Ok(false) };
    let since = now() - 3600;
    let waiting = move |t: &Transaction| lines(t, "WHERE ring AND told = 1 AND at > ?1 ORDER BY id LIMIT 1", [since]);
    let Some(l) = app.store.change(waiting).await?.pop() else {
        return Ok(false);
    };
    // The phone shows the title first: what happened. A body is never empty: a notifier may fill in one of its own.
    let from = if l.place.is_empty() {
        "In porter".to_owned()
    } else {
        format!("From {}", l.place)
    };
    n.deliver(&format!("{}: {}", l.who, l.what), &from).await?;
    let done = move |t: &Transaction| Ok(t.execute("UPDATE log SET told = 2 WHERE id = ?1", [l.id])?);
    app.store.change(done).await?;
    Ok(true)
}

/// Apart from the rest: a notifier that is down must not hold up the log.
pub async fn run_ring(app: Shared) {
    loop {
        let wait = match ring(&app).await {
            Ok(true) => continue,
            Ok(false) => 2,
            Err(e) => {
                tracing::error!("a notice was not sent, trying again in a minute: {e:#}");
                60
            }
        };
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

pub async fn run(app: Shared) {
    loop {
        match next(&app).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => tracing::error!("telling what happened: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
