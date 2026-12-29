// SPDX-License-Identifier: AGPL-3.0-or-later
//! The configuration file, written by the server's configuration. What it does not know, it refuses.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::Deserialize;
use store::groups::{Groups, Includes};
use url::{Host, Url};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    /// Only these may connect: nginx. Its `X-Real-IP` says who the visitor is.
    pub proxies: Vec<IpNet>,
    /// Porter's own address, `https://auth.example.org`.
    pub origin: String,
    /// What the sites and the keys share, `example.org`.
    pub domain: String,
    pub database: PathBuf,
    /// 32 bytes as hex, kept apart from the database and its backup.
    pub seal_key_file: PathBuf,
    /// As Authelia's `access_control`.
    pub rules: serde_json::Value,
    /// Switching account may ask for nothing here. Never the router's own address.
    pub home: Vec<IpNet>,
    pub owner_group: String,
    /// Who may have app tokens: whoever is in one of these groups. None named: everybody. Asked again at every use.
    #[serde(default)]
    pub tokens_for: Vec<String>,
    /// Accounts that must exist. Everybody else comes with an invite.
    #[serde(default)]
    pub people: Vec<Listed>,
    /// Names nobody may take with an invite, because an app may give them more.
    #[serde(default = "kept_names")]
    pub kept_names: Vec<String>,
    /// What the pages may give to people: nothing else, whatever a form says.
    #[serde(default)]
    pub gives: Vec<Give>,
    /// Whoever is in the group is in these too, and in what they include.
    #[serde(default)]
    pub includes: BTreeMap<String, Vec<String>>,
    /// People and invites are shown at home only.
    #[serde(default = "yes")]
    pub people_at_home_only: bool,
    /// Signing in to apps.
    pub openid: Option<Openid>,
    /// Apps that nobody opens with only a password, whatever the owner ticks or a rule says.
    #[serde(default)]
    pub always_both: Vec<AlwaysBoth>,
    /// Where porter's helpers ask. Never reachable through nginx.
    pub inside: Option<Inside>,
    /// Programs that lock or delete in their apps what removed people had there. They ask at `inside.listen`.
    #[serde(default)]
    pub helpers: Vec<Helper>,
    /// Where notices for the owner go: an apprise address, `http://` on an internal network.
    pub notify_url: Option<String>,
    /// None: every link is shown to the owner instead.
    pub mail: Option<Mail>,
    #[serde(default)]
    pub switching: Switching,
    #[serde(default)]
    pub sessions: Sessions,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inside {
    pub listen: SocketAddr,
    /// The helpers' key, 32 characters or more.
    pub key_file: PathBuf,
    /// The people they may ask about.
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Helper {
    /// Its own, 32 characters or more.
    pub key_file: PathBuf,
    /// What it answers for, as the pages call them.
    pub apps: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Openid {
    /// PEM, RSA. Authelia's is taken over, so apps notice nothing.
    pub key_file: PathBuf,
    pub clients: Vec<oidc::Client>,
}

/// One app, by every way into it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlwaysBoth {
    /// As the pages call it.
    pub app: String,
    /// Its ids in `openid.clients`.
    #[serde(default)]
    pub clients: Vec<String>,
    /// Its hosts that porter is asked about.
    #[serde(default)]
    pub sites: Vec<String>,
}

fn kept_names() -> Vec<String> {
    let names = [
        "admin",
        "administrator",
        "root",
        "system",
        "guest",
        "postmaster",
        "webmaster",
    ];
    names.map(String::from).to_vec()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listed {
    pub name: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
    /// An argon2id hash, as Authelia's. Only the first password.
    pub password_hash_file: Option<PathBuf>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Give {
    pub group: String,
    /// "Jellyfin: films"; with `app` only what sets it apart from the others there: "films".
    pub name: String,
    /// What it is for. Those with the same one are shown together.
    pub app: Option<String>,
    /// "A password is enough" is ticked beforehand when the owner gives it.
    #[serde(default)]
    pub password_enough: bool,
    /// Not shown any more; files that still have it are read.
    #[serde(default, rename = "about")]
    _about: serde::de::IgnoredAny,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mail {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password_file: PathBuf,
    pub from: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Switching {
    /// Accounts that ask for a key, whatever their page says.
    pub always_key: Vec<String>,
    /// For how many seconds after a key or code such an account asks for nothing, in the same browser. 0: every time.
    pub remember: i64,
}

impl Default for Switching {
    fn default() -> Self {
        let always_key = vec!["admin".into()];
        Switching {
            always_key,
            remember: 0,
        }
    }
}

/// In seconds.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sessions {
    pub whole: i64,
    pub idle: i64,
    /// Without "keep me signed in".
    pub short: i64,
}

impl Default for Sessions {
    fn default() -> Self {
        Sessions {
            whole: 30 * store::DAY,
            idle: 7 * store::DAY,
            short: 12 * 3600,
        }
    }
}

impl Config {
    pub fn read(file: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(file);
        let text = text.with_context(|| format!("reading {}", file.display()))?;
        let c: Config = serde_json::from_str(&text).context("the configuration")?;
        c.check()?;
        Ok(c)
    }

    pub fn check(&self) -> Result<()> {
        let u = Url::parse(&self.origin).context("origin")?;
        let host = u.host_str().unwrap_or_default();
        if u.scheme() != "https" || u.origin().ascii_serialization() != self.origin {
            bail!("origin must be https://host, nothing after it");
        }
        if !self.under(host) || !self.domain.contains('.') {
            bail!("origin must be on or under domain");
        }
        if self.proxies.is_empty() || self.owner_group.is_empty() {
            bail!("proxies and owner_group must not be empty");
        }
        if self.inside.is_none() && !self.helpers.is_empty() {
            bail!("helpers: they ask at `inside.listen`, which is missing");
        }
        let mut apps = BTreeSet::new();
        for h in &self.helpers {
            if h.apps.is_empty() {
                bail!("helpers: one has no apps");
            }
            for a in &h.apps {
                if a.trim().is_empty() || a.contains(char::is_control) || !apps.insert(a) {
                    bail!("helpers: {a:?} is empty or there twice");
                }
            }
        }
        // One that means nothing would leave its app open to a password alone, unnoticed.
        for b in &self.always_both {
            let known = |id: &String| self.openid.iter().flat_map(|o| &o.clients).any(|c| c.id == *id);
            if b.app.trim().is_empty() || b.clients.is_empty() && b.sites.is_empty() {
                bail!("always_both: {:?} names no app, or neither clients nor sites", b.app);
            }
            if let Some(c) = b.clients.iter().find(|c| !known(c)) {
                bail!("always_both: {c:?} is not in `openid.clients`");
            }
            let fine = |h: &String| self.under(h) && !h.contains(['*', '/', ':']) && h.to_ascii_lowercase() == *h;
            if let Some(h) = b.sites.iter().find(|h| !fine(h)) {
                bail!("always_both: {h:?} is not one of the sites here, in small letters");
            }
        }
        let groups = self.groups()?;
        for g in &self.gives {
            if g.group == self.owner_group || g.group.contains('\n') {
                bail!("the pages may not give the owner's group");
            }
            if g.password_enough && groups.of(&g.group).next().is_some() {
                bail!(
                    "gives: {:?} includes others, so `password_enough` cannot be its default",
                    g.group
                );
            }
            if groups.includes(&g.group, &self.owner_group) {
                bail!(
                    "gives: {:?} includes the owner's group, which the pages may not give",
                    g.group
                );
            }
        }
        if self.home.iter().chain(&self.proxies).any(|n| n.prefix_len() == 0) {
            bail!("a network that holds every address");
        }
        if !(0..=30 * store::DAY).contains(&self.switching.remember) {
            bail!("switching.remember is in seconds, 30 days at most");
        }
        Ok(())
    }

    /// What each group includes, and what the pages may give.
    /// The groups that the pages give for this app.
    pub fn opened_by(&self, app: &str) -> impl Iterator<Item = &String> {
        let its = move |g: &&Give| g.app.as_deref().unwrap_or(&g.name) == app;
        self.gives.iter().filter(its).map(|g| &g.group)
    }

    pub fn groups(&self) -> Result<Includes> {
        let gives = self.gives.iter().map(|g| (g.group.clone(), g.app.clone()));
        Includes::new(&self.includes, gives.collect())
    }

    /// The people it lists, with the hashes read from their files.
    pub fn listed(&self) -> Result<Vec<people::listed::Listed>> {
        let read = |f: &PathBuf| {
            let text = std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
            anyhow::Ok(text.trim().to_string())
        };
        let all = self.people.iter().map(|p| {
            Ok(people::listed::Listed {
                name: p.name.clone(),
                email: p.email.clone(),
                groups: p.groups.clone(),
                password_hash: p.password_hash_file.as_ref().map(read).transpose()?,
            })
        });
        let all = all.collect::<Result<Vec<_>>>()?;
        people::listed::check(&all)?;
        Ok(all)
    }

    fn under(&self, host: &str) -> bool {
        host == self.domain || host.strip_suffix(&self.domain).is_some_and(|h| h.ends_with('.'))
    }

    /// Where to go after signing in, rebuilt from its parts: only our own sites (19).
    pub fn target(&self, rd: &str) -> Option<Url> {
        let u = Url::parse(rd).ok()?;
        let Host::Domain(host) = u.host()? else {
            return None;
        };
        let plain = u.scheme() == "https" && u.port().is_none() && u.username().is_empty() && u.password().is_none();
        if !plain || !self.under(host) {
            return None;
        }
        let mut clean = Url::parse(&format!("https://{host}/")).ok()?;
        clean.set_path(u.path());
        clean.set_query(u.query());
        Some(clean)
    }

    /// The sites that nobody opens with only a password.
    pub fn always_both_sites(&self) -> Vec<&str> {
        let all = self.always_both.iter().flat_map(|b| &b.sites);
        all.map(String::as_str).collect()
    }

    /// Are app tokens for somebody in these groups?
    pub fn has_tokens(&self, groups: &Groups) -> bool {
        let who = &self.tokens_for;
        who.is_empty() || groups.that_open().iter().any(|g| who.contains(g))
    }

    pub fn at_home(&self, ip: IpAddr) -> bool {
        self.home.iter().any(|n| n.contains(&ip))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::json;

    pub fn example() -> Config {
        let c = json!({
            "listen": "127.0.0.1:0", "proxies": ["127.0.0.0/8"],
            "origin": "https://auth.example.org", "domain": "example.org",
            "database": "", "seal_key_file": "", "home": ["192.0.2.0/24"], "owner_group": "admin",
            "gives": [{"group": "films", "name": "Jellyfin: films"}, {"group": "series", "name": "Jellyfin: series"}],
            "mail": {"host": "", "port": 465, "user": "", "password_file": "", "from": ""},
            "rules": {"default_policy": "deny", "rules": [
                {"domain": "open.example.org", "policy": "bypass"},
                {"domain": "photos.example.org", "policy": "one_factor", "subject": "group:user"},
                {"domain": "router.example.org", "policy": "two_factor", "subject": "group:admin"},
            ]},
        });
        serde_json::from_value(c).unwrap()
    }

    #[test]
    fn only_our_own_sites() {
        let c = example();
        c.check().unwrap();
        for (rd, to) in [
            ("https://photos.example.org/a?b=1#c", "https://photos.example.org/a?b=1"),
            ("https://EXAMPLE.org", "https://example.org/"),
        ] {
            assert_eq!(c.target(rd).unwrap().as_str(), to);
        }
        for rd in [
            "",
            "/me",
            "//photos.example.org",
            "http://photos.example.org/",
            "https://evilexample.org/",
            "https://example.org.evil.net/",
            "https://photos.example.org@evil.net/",
            "https://a:b@photos.example.org/",
            "https://photos.example.org:8443/",
            "javascript:alert(1)",
            "https://192.0.2.1/",
            "https://evil.net\\@photos.example.org/",
            "https://evil.net/?.example.org",
        ] {
            assert_eq!(c.target(rd), None, "{rd}");
        }
    }

    #[test]
    fn the_example_is_valid() {
        let c: Config = serde_json::from_str(include_str!("../../../examples/porter.json")).unwrap();
        c.check().unwrap();
        rules::Rules::parse(&c.rules).unwrap();
        assert!(c.gives.len() == 2 && c.openid.is_some() && c.inside.is_some() && c.mail.is_some());
    }

    fn wrong_with(includes: BTreeMap<String, Vec<String>>) -> bool {
        let c = Config { includes, ..example() };
        c.check().is_err()
    }

    #[test]
    fn it_refuses_what_makes_no_sense() {
        let wrong = |f: fn(&mut Config)| {
            let mut c = example();
            f(&mut c);
            c.check().is_err()
        };
        assert!(wrong(|c| c.origin = "http://auth.example.org".into()));
        assert!(wrong(|c| c.origin = "https://auth.example.org/".into()));
        assert!(wrong(|c| c.origin = "https://auth.example.net".into()));
        assert!(wrong(|c| c.proxies.clear()));
        assert!(wrong(|c| c.home = vec!["0.0.0.0/0".parse().unwrap()]));
        assert_eq!(example().switching.always_key, ["admin"]);
        assert_eq!(example().switching.remember, 0);
        for always in [
            json!({"app": "Safe"}),
            json!({"app": "", "sites": ["safe.example.org"]}),
            json!({"app": "Safe", "clients": ["nobody"]}),
            json!({"app": "Safe", "sites": ["*.example.org"]}),
            json!({"app": "Safe", "sites": ["safe.example.net"]}),
        ] {
            let mut c = example();
            c.always_both = vec![serde_json::from_value(always.clone()).unwrap()];
            assert!(c.check().is_err(), "{always}");
        }
        let mut c = example();
        c.always_both = serde_json::from_value(json!([{"app": "Safe", "sites": ["safe.example.org"]}])).unwrap();
        c.check().unwrap();
        let includes = |all| wrong_with(serde_json::from_value(all).unwrap());
        let helpers = |c: &mut Config, apps: &[&str]| {
            let one = |a: &&str| json!({"key_file": "k", "apps": [a]});
            c.helpers = serde_json::from_value(apps.iter().map(one).collect()).unwrap();
        };
        let mut c = example();
        helpers(&mut c, &["Music"]);
        assert!(c.check().is_err(), "nowhere to ask");
        c.inside = serde_json::from_value(json!({"listen": "127.0.0.1:1", "key_file": "k", "groups": []})).unwrap();
        c.check().unwrap();
        helpers(&mut c, &["Music", "Music"]);
        assert!(c.check().is_err());
        let easy = |c: &mut Config| {
            c.gives =
                serde_json::from_value(json!([{"group": "films", "name": "x", "password_enough": true}])).unwrap();
        };
        let mut c = example();
        easy(&mut c);
        c.check().unwrap();
        c.includes = serde_json::from_value(json!({"films": ["series"]})).unwrap();
        assert!(c.check().is_err(), "it would seem to reach the series");
        assert!(includes(json!({"a": ["b"], "b": ["a"]})), "a loop");
        assert!(
            includes(json!({"films": ["boss"], "boss": ["admin"]})),
            "the owner's, two levels down"
        );
        assert!(!includes(json!({"user": ["films"], "boss": ["admin"]})));
        assert!(wrong(|c| c.switching.remember = -1));
        assert!(wrong(|c| c.switching.remember = 31 * store::DAY));
        assert!(serde_json::from_value::<Switching>(json!({"alwayskey": []})).is_err());
    }
}
