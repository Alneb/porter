// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `porter serve` and its helpers say to each other: the pass that tells who opened a page, and the
//! questions on porter's inner address (`/inside/...`), asked with the helpers' key.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The header with the helpers' key.
pub const KEY: &str = "x-porter-key";

pub fn key(file: &Path) -> Result<String> {
    let k = std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let k = k.trim();
    if k.len() < 32 || !k.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("{} must hold at least 32 plain characters", file.display());
    }
    Ok(k.into())
}

/// `/inside/people`: who may use the helper's app.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    pub name: String,
    pub groups: Vec<String>,
    /// Not paused, not over, let in.
    pub active: bool,
    /// Came with an invite.
    #[serde(default)]
    pub guest: bool,
    /// When they were last signed out everywhere: what is older must end.
    #[serde(default)]
    pub out_at: i64,
    /// Theirs already in the helper's app, by its name there: the owner says so.
    #[serde(default)]
    pub known_as: Option<String>,
}

/// What the helper says when it asks for them, so that the owner can choose from it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Accounts {
    /// What the app is called.
    pub app: String,
    /// Accounts in its app that may be given to somebody: nobody's yet, and no administrator's.
    pub free: Vec<String>,
    /// People who have one: their name here, and the account's name there (empty: it was deleted).
    pub has: BTreeMap<String, String>,
}

/// What a helper does in its app with the account of somebody who was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum How {
    /// Locked, everything kept.
    Archive,
    Delete,
}

/// `GET /inside/gone`: removed, and at least one of the helper's apps has not said that it is done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gone {
    /// What apps know them by (`sub`).
    pub id: String,
    pub name: String,
    pub known_as: Option<String>,
    /// All they were in.
    pub groups: Vec<String>,
    pub how: How,
    pub at: i64,
    /// Of the helper's apps, those still to do.
    pub apps: Vec<String>,
}

/// `POST /inside/gone`: what came of it. Answered with `false` when they are not to go in this way any more.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ended {
    pub app: String,
    pub name: String,
    pub how: How,
    pub done: bool,
    /// Why not. The owner reads it.
    #[serde(default)]
    pub error: Option<String>,
    /// With `done`: something the owner should know.
    #[serde(default)]
    pub note: Option<String>,
}

impl Person {
    pub fn is_in(&self, group: &str) -> bool {
        self.groups.iter().any(|g| g == group)
    }
}

/// `/inside/password`: is it theirs? Answered with `true` or `false`.
#[derive(Serialize, Deserialize)]
pub struct AskPassword {
    pub name: String,
    pub password: Zeroizing<String>,
    pub ip: IpAddr,
    /// The helper saw them sign in on this device or from this address before.
    #[serde(default)]
    pub known: bool,
}

/// `/inside/new-device`: they signed in on one not seen before, and get a mail about it.
#[derive(Serialize, Deserialize)]
pub struct NewDevice {
    pub app: String,
    pub name: String,
    pub ip: IpAddr,
}

/// Porter's answer to nginx carries it, and nginx hands it to the helper: who opened this page. The
/// helper needs no cookie for that, and a pass is good for nothing else.
pub const PASS: &str = "x-porter-pass";
const LASTS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pass {
    pub user: String,
    /// How many this session proved.
    pub factors: u8,
}

/// `key`: the helper's. `host`: the only site it is for.
pub fn seal_pass(key: &str, host: &str, p: &Pass, now: i64) -> String {
    let said = format!("{}:{}:{}", p.factors, now + LASTS, p.user);
    format!("{}:{said}", hex::encode(sign(key, host, &said).finalize().into_bytes()))
}

/// None: not from porter, too old, or for another site.
pub fn open_pass(key: &str, host: &str, pass: &str, now: i64) -> Option<Pass> {
    let (mac, said) = pass.split_once(':')?;
    sign(key, host, said).verify_slice(&hex::decode(mac).ok()?).ok()?;
    let mut parts = said.splitn(3, ':');
    let (factors, until, user) = (parts.next()?, parts.next()?, parts.next()?);
    let good = until.parse::<i64>().ok()? > now;
    let factors = factors.parse().ok()?;
    good.then(|| Pass {
        user: user.into(),
        factors,
    })
}

// HMAC takes a key of any length.
#[allow(clippy::expect_used)]
fn sign(key: &str, host: &str, said: &str) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("any length");
    // A host has no line end, so the parts cannot be shifted.
    m.update(format!("pass\n{host}\n{said}").as_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pass_is_for_one_site_and_one_minute() {
        let ana = Pass {
            user: "ana".into(),
            factors: 1,
        };
        let pass = seal_pass("key", "films.example.org", &ana, 100);
        let open = |key, host, pass: &str, now| open_pass(key, host, pass, now);
        assert_eq!(open("key", "films.example.org", &pass, 159), Some(ana));
        assert_eq!(open("key", "films.example.org", &pass, 160), None);
        assert_eq!(open("key", "photos.example.org", &pass, 101), None);
        assert_eq!(open("other", "films.example.org", &pass, 101), None);
        for (from, to) in [(":1:", ":2:"), (":160:", ":999:"), (":ana", ":admin")] {
            assert_eq!(open("key", "films.example.org", &pass.replacen(from, to, 1), 101), None);
        }
        assert_eq!(open("key", "films.example.org", "", 101), None);
    }
}
