// SPDX-License-Identifier: AGPL-3.0-or-later
//! The configuration file (TOML, every key checked, unknown keys refused).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::Deserialize;

/// Where an account may sign in with its Jellyfin password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Password {
    Always,
    /// Only from `admin_networks`.
    Local,
    /// Only with a one-time code, or through porter in a browser.
    Never,
}

/// Where a real browser is sent to sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Browser {
    /// Jellyfin's own form.
    Form,
    /// A page offering porter and the form, skipped when porter already knows them.
    Choose,
    /// Straight to porter.
    Porter,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    /// Whose Jellyfin account it is, by their name at porter.
    pub person: String,
    pub jellyfin: String,
    pub password: Password,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub state_file: PathBuf,
    /// Jellyfin's internal URL.
    pub jellyfin_url: String,
    /// A Jellyfin API key: it approves sign-ins, so it can act as any user.
    pub api_key_file: PathBuf,
    /// Jellyfin's public origin (`https://jellyfin.example.com`).
    pub public_origin: String,
    /// The gate's own pages on that origin.
    #[serde(default = "d_base")]
    pub base_path: String,
    /// Porter's inner address, and this gate's key to it.
    pub porter_url: String,
    pub porter_key_file: PathBuf,
    /// Porter's public address, `https://auth.example.com`.
    pub porter_origin: String,
    /// The reverse proxy (only it may state the client address).
    pub trusted_proxies: Vec<IpNet>,
    /// Where administration works.
    pub admin_networks: Vec<IpNet>,
    /// Where Jellyfin API keys work (dashboards, scripts), administration included: that is
    /// what a key is. Elsewhere they are refused.
    #[serde(default)]
    pub api_key_networks: Vec<IpNet>,
    /// `false`: refuse nothing, only log what would be refused.
    pub enforce: bool,
    /// Accept a token this gate did not issue once Jellyfin confirms whose it is, so nobody
    /// has to sign in again when the gate is introduced. Turn off afterwards.
    #[serde(default)]
    pub adopt_existing: bool,
    #[serde(default = "d_browser")]
    pub browser: Browser,
    /// Media without a token: ends after this long without requests…
    #[serde(default = "d_idle")]
    pub lease_idle_hours: u32,
    /// …and needs a request with a token at least this often.
    #[serde(default = "d_max")]
    pub lease_max_hours: u32,
    /// Where to tell the owner about somebody known who was refused (JSON `title`, `body`).
    #[serde(default)]
    pub notify_url: Option<String>,
    #[serde(default)]
    pub accounts: Vec<Account>,
    /// Porter's people. Absent: Jellyfin's own accounts only.
    #[serde(default)]
    pub people: Option<People>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct People {
    /// Group → the libraries a new account of its members sees, by Jellyfin's names. Only members of
    /// one of these, when also active, may use Jellyfin. They follow the
    /// groups and this list; what is changed by hand in Jellyfin stays until one of them changes.
    pub groups: BTreeMap<String, Vec<String>>,
    /// Signed-in devices per person; past it the longest unused goes.
    #[serde(default = "d_devices")]
    pub devices: usize,
    /// For people who came with an invite. They may not download either.
    #[serde(default = "d_guest_devices")]
    pub guest_devices: usize,
}

fn d_devices() -> usize {
    10
}
fn d_guest_devices() -> usize {
    3
}

fn d_base() -> String {
    "/porter".into()
}
fn d_browser() -> Browser {
    Browser::Choose
}
fn d_idle() -> u32 {
    2
}
fn d_max() -> u32 {
    24
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let c: Config = toml::from_str(text)?;
        c.validate()?;
        Ok(c)
    }

    fn validate(&self) -> Result<()> {
        // The routes are made by adding to it, so nothing that a proxy might tidy.
        let plain = |s: &str| {
            let fine = |c: char| c.is_ascii_alphanumeric() || "-_".contains(c);
            !s.is_empty() && s.chars().all(fine)
        };
        let base = self.base_path.to_ascii_lowercase();
        let parts: Vec<_> = base.split('/').collect();
        if parts.len() < 2 || !parts[0].is_empty() || !parts[1..].iter().all(|s| plain(s)) || parts[1] == "web" {
            bail!("base_path must be a path Jellyfin does not use, like \"/porter\"");
        }
        for (name, origin) in [
            ("public_origin", &self.public_origin),
            ("porter_origin", &self.porter_origin),
        ] {
            // No port: porter signs its passes for a host.
            let host = origin.strip_prefix("https://").unwrap_or_default();
            let fine = |c: char| c.is_ascii_alphanumeric() || "-.".contains(c);
            if host.is_empty() || !host.chars().all(fine) {
                bail!("{name} must be like https://films.example.com, with nothing after it");
            }
        }
        if self.trusted_proxies.is_empty() {
            bail!("trusted_proxies must name the reverse proxy");
        }
        if !(1..=24).contains(&self.lease_idle_hours) || !(self.lease_idle_hours..=168).contains(&self.lease_max_hours)
        {
            bail!("lease_idle_hours must be 1 to 24, and lease_max_hours from that to 168");
        }
        if let Some(p) = &self.people {
            if p.groups.is_empty() || p.groups.values().any(Vec::is_empty) {
                bail!("people.groups: name at least one group, and at least one of Jellyfin's libraries for each");
            }
            if p.devices == 0 || p.guest_devices == 0 {
                bail!("people: at least one device each");
            }
        }
        for (i, a) in self.accounts.iter().enumerate() {
            if a.person.is_empty() || a.jellyfin.is_empty() {
                bail!("accounts: names must not be empty");
            }
            for b in &self.accounts[..i] {
                if a.person == b.person || same(&a.jellyfin, &b.jellyfin) {
                    bail!("accounts: {} / {} is listed twice", a.person, a.jellyfin);
                }
            }
        }
        Ok(())
    }

    pub fn by_person(&self, user: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.person == user)
    }

    pub fn by_jellyfin(&self, user: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| same(&a.jellyfin, user))
    }

    pub fn is_local(&self, ip: IpAddr) -> bool {
        crate::net::contains(&self.admin_networks, ip)
    }

    pub fn may_administer(&self, ip: IpAddr) -> bool {
        self.is_local(ip) || crate::net::contains(&self.api_key_networks, ip)
    }

    /// Where a sign-in through porter starts.
    pub fn start(&self) -> String {
        format!("{}/start", self.base_path)
    }
}

/// Jellyfin compares user names without case.
fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../examples/jellyfin.toml");

    #[test]
    fn the_example_is_valid_and_mistakes_are_not() {
        Config::parse(EXAMPLE).unwrap();
        for (from, to) in [
            ("base_path = \"/porter\"", "base_path = \"/web\""),
            ("jellyfin.example.com\"\n", "jellyfin.example.com/\"\n"),
            ("enforce =", "enforced ="),
            ("lease_idle_hours = 2", "lease_idle_hours = 48"),
            ("jellyfin = \"bob\"", "jellyfin = \"Alice\""),
        ] {
            assert!(EXAMPLE.contains(from), "{from}");
            assert!(Config::parse(&EXAMPLE.replacen(from, to, 1)).is_err(), "{to}");
        }
    }
}
