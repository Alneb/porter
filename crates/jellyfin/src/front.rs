// SPDX-License-Identifier: AGPL-3.0-or-later
//! What apps ask before anybody signs in. The gate answers it, so that a stranger's request never reaches
//! Jellyfin: from a copy, or, for Quick Connect, with a request of its own made from checked parts.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::brake::Brake;
use crate::creds::Device;
use crate::http::broken;
use crate::jellyfin::Jellyfin;
use crate::net;

const FRESH: Duration = Duration::from_secs(60);
/// How long to wait for an answer, and how long not to ask again without one.
const PATIENCE: Duration = Duration::from_secs(3);
const AWAY: Duration = Duration::from_secs(2);
/// Quick Connect codes for one home in a quarter of an hour.
const CODES: u32 = 30;

const JSON: &str = "application/json; charset=utf-8";

type Copied = (StatusCode, Bytes);

pub struct Front {
    copies: Mutex<HashMap<&'static str, (Instant, Option<Copied>)>>,
    codes: Brake<IpAddr>,
}

impl Default for Front {
    fn default() -> Self {
        Front {
            copies: Mutex::default(),
            codes: Brake::new(CODES, 15 * 60),
        }
    }
}

/// Jellyfin's own path for what was asked, however it was spelled. The query is ignored.
pub fn copied(segs: &[&str]) -> Option<&'static str> {
    Some(match segs {
        ["system", "info", "public"] => "/System/Info/Public",
        ["system", "ping"] => "/System/Ping",
        ["branding", "configuration"] => "/Branding/Configuration",
        ["branding", "css" | "css.css"] => "/Branding/Css",
        ["branding", "splashscreen"] => "/Branding/Splashscreen",
        ["quickconnect", "enabled"] => "/QuickConnect/Enabled",
        _ => return None,
    })
}

fn kind(path: &str, status: StatusCode, body: &[u8]) -> &'static str {
    match path {
        "/Branding/Css" => "text/css; charset=utf-8",
        "/Branding/Splashscreen" if status == StatusCode::OK => match body {
            [0x89, b'P', b'N', b'G', ..] => "image/png",
            [b'R', b'I', b'F', b'F', ..] => "image/webp",
            _ => "image/jpeg",
        },
        _ => JSON,
    }
}

impl Front {
    /// `origin`: Jellyfin's public address. Asked by the gate, it would tell its inner one.
    pub async fn copy(&self, jf: &Jellyfin, origin: &str, path: &'static str) -> Response {
        // One question at a time: the others wait for its answer, also when that is "none".
        let mut all = self.copies.lock().await;
        let kept = all.get(path).filter(|(at, c)| {
            let lasts = if c.is_some() { FRESH } else { AWAY };
            at.elapsed() < lasts
        });
        let copy = match kept {
            Some((_, c)) => c.clone(),
            None => {
                let read = timeout(PATIENCE, read(jf, origin, path)).await;
                let c = match read.unwrap_or_else(|_| Err(anyhow::anyhow!("no answer in time"))) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        tracing::warn!(target: "gate", "asking Jellyfin for {path}: {e:#}");
                        None
                    }
                };
                all.insert(path, (Instant::now(), c.clone()));
                c
            }
        };
        drop(all);
        match copy {
            Some((status, body)) => {
                let kind = kind(path, status, &body);
                (status, [(header::CONTENT_TYPE, kind)], body).into_response()
            }
            None => StatusCode::BAD_GATEWAY.into_response(),
        }
    }

    /// A code to show. Jellyfin sees the app's description of itself, encoded anew, and nothing else.
    pub async fn quick_start(&self, jf: &Jellyfin, d: &Device, ip: IpAddr, now: i64) -> Response {
        if !self.codes.take(net::home(ip), now) {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        answer(jf.quick_start(d, ip).await)
    }

    pub async fn quick_state(&self, jf: &Jellyfin, d: &Device, ip: IpAddr, query: &str) -> Response {
        let secret = query.split('&').find_map(|p| {
            let (k, v) = p.split_once('=')?;
            k.eq_ignore_ascii_case("secret").then_some(v)
        });
        let plain = |s: &&str| (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric());
        match secret.filter(plain) {
            Some(s) => answer(jf.quick_state(s, d, ip).await),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }
}

fn answer(r: Result<(StatusCode, Bytes)>) -> Response {
    match r {
        Ok((s, b)) => (s, [(header::CONTENT_TYPE, JSON)], b).into_response(),
        Err(e) => broken("Quick Connect", &e),
    }
}

async fn read(jf: &Jellyfin, origin: &str, path: &str) -> Result<(StatusCode, Bytes)> {
    let (status, body) = jf.public(path).await?;
    if status.is_redirection() || status.is_server_error() {
        bail!("{path} answered {status}");
    }
    if path != "/System/Info/Public" || status != StatusCode::OK {
        return Ok((status, body));
    }
    let mut v: serde_json::Value = serde_json::from_slice(&body).context("Jellyfin's description of itself")?;
    v["LocalAddress"] = origin.into();
    Ok((status, serde_json::to_vec(&v)?.into()))
}

/// The time to a fraction of a second: apps that play together set their clocks by it.
pub fn clock() -> Response {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let now = moment(since.as_secs(), since.subsec_nanos());
    let t = serde_json::json!({ "RequestReceptionTime": now, "ResponseTransmissionTime": now });
    (StatusCode::OK, [(header::CONTENT_TYPE, JSON)], t.to_string()).into_response()
}

/// As Jellyfin writes it: `2026-12-25T05:07:29.2434204Z`.
fn moment(secs: u64, nanos: u32) -> String {
    let (y, m, d) = web::me::civil(i64::try_from(secs).unwrap_or_default());
    let (h, min, s) = (secs / 3600 % 24, secs / 60 % 60, secs % 60);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.{:07}Z", nanos / 100)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_moment() {
        assert_eq!(
            super::moment(1_798_175_249, 243_420_499),
            "2026-12-25T05:07:29.2434204Z"
        );
        assert_eq!(super::moment(0, 0), "1970-01-01T00:00:00.0000000Z");
    }
}
