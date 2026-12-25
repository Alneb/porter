// SPDX-License-Identifier: AGPL-3.0-or-later
//! `porter jellyfin FILE`: a gate in front of Jellyfin (docs/JELLYFIN.md).
//!
//! nginx asks it about every request and sends it the sign-in calls, so nothing reaches Jellyfin
//! without a sign-in, and no app has to change. A process of its own, without porter's database.

mod alerts;
mod brake;
pub mod call;
mod codes;
mod config;
mod creds;
mod csrf;
#[cfg(test)]
mod e2e;
mod file;
mod front;
mod http;
mod jellyfin;
mod net;
pub mod notify;
mod page;
mod pages;
mod people;
mod porter;
pub mod report;
mod routes;
mod state;
mod strangers;
mod ui;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::signal::unix::{SignalKind, signal};

/// Seconds since the Unix epoch. Saturates instead of panicking on a clock before 1970.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// From the operating system. It panics only if that has none: going on without would be worse.
#[allow(clippy::expect_used)]
fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("the OS random number generator failed");
    b
}

/// Work that changes something, run to its end even when whoever asked is gone: a dropped connection
/// drops its handler at the next `await`. `None`: it panicked (already in the log).
async fn to_the_end<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> Option<T> {
    tokio::spawn(work).await.ok()
}

/// Reads everything it needs, and starts nothing.
pub fn check(file: &Path) -> Result<()> {
    build(config::Config::load(file)?).map(drop)
}

pub async fn serve(file: &Path) -> Result<()> {
    run(build(config::Config::load(file)?)?).await
}

fn build(cfg: config::Config) -> Result<http::App> {
    let key = std::fs::read_to_string(&cfg.api_key_file)
        .with_context(|| format!("reading {}", cfg.api_key_file.display()))?;
    let rules = state::LeaseRules {
        idle: i64::from(cfg.lease_idle_hours) * 3600,
        max: i64::from(cfg.lease_max_hours) * 3600,
    };
    let porter = Arc::new(porter::Porter::new(&cfg.porter_url, &cfg.porter_key_file)?);
    let people = match &cfg.people {
        Some(p) => {
            let listed = cfg
                .accounts
                .iter()
                .map(|a| (a.person.clone(), a.jellyfin.to_lowercase()))
                .collect();
            Some(people::People::open(
                p.clone(),
                &cfg.state_file,
                porter.clone(),
                listed,
            )?)
        }
        None => None,
    };
    let notify = cfg.notify_url.as_deref().map(notify::Notifier::new);
    Ok(http::App {
        people,
        jellyfin: jellyfin::Jellyfin::new(&cfg.jellyfin_url, &key)?,
        porter,
        csrf: csrf::Csrf::default(),
        state: state::State::open(cfg.state_file.clone(), rules)?,
        codes: codes::Codes::default(),
        guesses: brake::Guesses::default(),
        front: front::Front::default(),
        alerts: alerts::Alerts::new(notify.transpose()?),
        strangers: strangers::Strangers::default(),
        cfg,
    })
}

async fn run(app: http::App) -> Result<()> {
    let listen = app.cfg.listen;
    let listener = tokio::net::TcpListener::bind(listen).await;
    let listener = listener.with_context(|| format!("listening on {listen}"))?;
    tracing::info!(%listen, enforce = app.cfg.enforce, "in front of Jellyfin");
    let app = Arc::new(app);
    if app.people.is_some() {
        let app = app.clone();
        tokio::spawn(async move {
            let mut minute = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                minute.tick().await;
                let Some(p) = &app.people else { return };
                if let Err(e) = p.follow(&app.jellyfin, &app.state).await {
                    tracing::error!("following porter: {e:#}");
                }
                for what in p.news() {
                    app.alerts.trouble(&what);
                }
            }
        });
    }
    let mut term = signal(SignalKind::terminate())?;
    let service = http::router(app.clone()).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service)
        .with_graceful_shutdown(async move {
            term.recv().await;
        })
        .await?;
    app.state.finish();
    Ok(())
}
