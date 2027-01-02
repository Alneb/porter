// SPDX-License-Identifier: AGPL-3.0-or-later
//! `porter serve CONFIG`: signing in, and nginx's question who may open what.
//!
//! Numbers in brackets in the comments, as (17), are the rules in docs/SECURITY.md.

mod about;
mod accounts;
mod act;
mod answer;
mod api;
mod app;
mod app_tokens;
mod config;
mod door;
#[cfg(test)]
mod e2e;
mod enter;
mod goodbye;
mod inside;
mod letters;
mod links;
mod mail;
mod mailed;
mod me;
mod openid;
mod owner;
mod tell;
mod visitor;

use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use people::gone::How;
use signin::link::Purpose;

#[tokio::main]
async fn main() -> Result<()> {
    // Plain: a ban by address reads these lines (docs/CONFIG.md).
    tracing_subscriber::fmt().without_time().with_ansi(false).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve", file] => serve(Path::new(file)).await,
        ["check", file] => check(Path::new(file)),
        ["health", url] => {
            let at = jellyfin::call::Neighbour::new("the address", url)?;
            let (status, _) = at.send(axum::http::Method::GET, "", &[], None).await?;
            anyhow::ensure!(status.is_success(), "it answered {status}");
            Ok(())
        }
        ["jellyfin", file] => jellyfin::serve(Path::new(file)).await,
        ["jellyfin-check", file] => jellyfin::check(Path::new(file)),
        ["jellyfin-report"] => {
            print!("{}", jellyfin::report::run(std::io::stdin().lock())?);
            Ok(())
        }
        [what @ ("recover" | "password"), file, name] => {
            let app = app::App::open(config::Config::read(Path::new(file))?)?;
            app.follow().await?;
            let purpose = match what {
                "password" => Purpose::NewPassword,
                _ => Purpose::Recover,
            };
            println!("{}", links::print(&app, name, purpose).await?);
            Ok(())
        }
        ["remove", file, name, how @ ("archive" | "delete")] => {
            let app = app::App::open(config::Config::read(Path::new(file))?)?;
            app.follow().await?;
            let how = if how == "delete" { How::Delete } else { How::Archive };
            owner::remove_here(&app, name, how).await
        }
        _ => bail!(
            "usage: porter serve|check CONFIG, porter health URL, porter jellyfin|jellyfin-check FILE, porter jellyfin-report < LOG, \
             porter password|recover CONFIG NAME, porter remove CONFIG NAME archive|delete\n\
             check does not open the database: it cannot see that a name in `people` is taken by somebody who was \
             invited or removed. serve leaves such a person out, writes an error and tells the owner."
        ),
    }
}

/// Reads everything `serve` needs, and leaves its database alone.
fn check(file: &Path) -> Result<()> {
    let cfg = config::Config::read(file)?;
    cfg.listed()?;
    if let Some(m) = &cfg.mail {
        mail::smtp(m)?;
    }
    app::App::in_memory(cfg).map(drop)
}

async fn serve(file: &Path) -> Result<()> {
    let app = app::App::open(config::Config::read(file)?)?;
    app.follow().await?;
    let at = app.cfg.listen;
    let listener = tokio::net::TcpListener::bind(at).await;
    let listener = listener.with_context(|| format!("listening on {at}"))?;
    let post = app.clone();
    tokio::spawn(async move {
        // People can still sign in without mail; they cannot while the program restarts over it.
        if let Err(e) = mail::run(post).await {
            tracing::error!("no more mail is sent: {e:#}");
        }
    });
    tokio::spawn(tidy(app.clone()));
    tokio::spawn(tell::run(app.clone()));
    tokio::spawn(tell::run_ring(app.clone()));
    tokio::spawn(goodbye::run(app.clone()));
    let last = app.clone();
    if let Some(i) = &app.cfg.inside {
        let listener = tokio::net::TcpListener::bind(i.listen).await;
        let listener = listener.with_context(|| format!("listening on {}", i.listen))?;
        let key = app.pass_key.clone().context("the helpers' key")?;
        let router = inside::router(app.clone(), key, i.groups.clone());
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, router).await {
                tracing::error!("the helpers get no more answers: {e:#}");
            }
        });
    }
    let service = app::router(app).into_make_service_with_connect_info::<SocketAddr>();
    let stop = async {
        let term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
        if let Ok(mut term) = term {
            term.recv().await;
        }
    };
    axum::serve(listener, service).with_graceful_shutdown(stop).await?;
    // What happened in the last moment is told too.
    tell::next(&last).await.map(drop)
}

/// Every hour: what no longer matters is deleted, and people hear which of their app tokens end soon.
async fn tidy(app: std::sync::Arc<app::App>) {
    loop {
        let now = app::now();
        let work = move |t: &store::Transaction| {
            signin::session::forget_old(t, now)?;
            signin::tries::forget_old(t, now)?;
            oidc::forget_old(t, now)?;
            t.execute("DELETE FROM links WHERE until <= ?1", [now])?;
            tokens::forget_old(t, now)?;
            t.execute("DELETE FROM known WHERE until <= ?1", [now])?;
            t.execute("DELETE FROM log WHERE at <= ?1", [now - 90 * store::DAY])?;
            Ok(())
        };
        if let Err(e) = app.store.change(work).await {
            tracing::error!("tidying up: {e:#}");
        }
        if let Err(e) = app_tokens::remind(&app, now).await {
            tracing::error!("telling whose app tokens end soon: {e:#}");
        }
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}
