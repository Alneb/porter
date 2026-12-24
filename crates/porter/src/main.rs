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
mod compare;
mod config;
mod door;
#[cfg(test)]
mod e2e;
mod enter;
mod goodbye;
mod import;
mod inside;
mod letters;
mod links;
mod mail;
mod me;
mod openid;
mod owner;
mod tell;
mod visitor;

use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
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
        ["compare", rules, people] => {
            let read = |f: &str| std::fs::read_to_string(f).with_context(|| format!("reading {f}"));
            print!(
                "{}",
                compare::run(&read(rules)?, &read(people)?, std::io::stdin().lock())?
            );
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
        ["import-try", file, ref from @ ..] => import(Path::new(file), from, true).await,
        ["import", file, ref from @ ..] => import(Path::new(file), from, false).await,
        _ => bail!(
            "usage: porter serve|check CONFIG, porter health URL, porter jellyfin|jellyfin-check FILE, porter jellyfin-report < LOG, \
             porter compare RULES PEOPLE < LOG, \
             porter password|recover CONFIG NAME, \
             porter import-try|import CONFIG AUTHELIA_DB USERS_YML STORAGE_KEY_FILE [LATCHKEY_TOKENS [LATCHKEY_SWITCHING]]"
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

/// `only_try`: into a database in memory, to see what it would say.
async fn import(file: &Path, from: &[&str], only_try: bool) -> Result<()> {
    let [db, users, key, ref more @ ..] = *from else {
        bail!("which database, users file and storage key?");
    };
    let (tokens, switching) = match *more {
        [] => (None, None),
        [tokens] => (Some(Path::new(tokens)), None),
        [tokens, switching] => (Some(Path::new(tokens)), Some(Path::new(switching))),
        _ => bail!("too many files"),
    };
    let from = import::From::open(Path::new(db), Path::new(users), Path::new(key), tokens, switching)?;
    let cfg = config::Config::read(file)?;
    let app = if only_try {
        app::App::in_memory(cfg)?
    } else {
        app::App::open(cfg)?
    };
    let (inner, now) = (app.clone(), app::now());
    let host = app.cfg.origin.trim_start_matches("https://").to_string();
    let work = move |t: &store::Transaction| from.bring(t, &inner.seal, &host, now);
    let said = app.store.change(work).await?;
    for line in said {
        println!("{line}");
    }
    Ok(())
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

/// Every hour: what no longer matters is deleted.
async fn tidy(app: std::sync::Arc<app::App>) {
    loop {
        let now = app::now();
        let work = move |t: &store::Transaction| {
            signin::session::forget_old(t, now)?;
            signin::tries::forget_old(t, now)?;
            oidc::forget_old(t, now)?;
            t.execute("DELETE FROM links WHERE until <= ?1", [now])?;
            t.execute("DELETE FROM tokens WHERE until <= ?1", [now])?;
            t.execute("DELETE FROM known WHERE until <= ?1", [now])?;
            t.execute("DELETE FROM log WHERE at <= ?1", [now - 90 * store::DAY])?;
            Ok(())
        };
        if let Err(e) = app.store.change(work).await {
            tracing::error!("tidying up: {e:#}");
        }
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}
