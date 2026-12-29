// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who may open what.
//!
//! The rules come from the server's configuration, in the shape Authelia 4.39 gives them (as JSON),
//! and get the same answers: `tools/compare-rules.py` asks both. That is what lets the two be swapped.
//!
//! - Rules are tried in order and the FIRST whose every criterion matches wins; none: `default_policy`.
//! - `domain`: exact names, or `*.example.com` for any subdomain (not the apex).
//! - `resources`: regexes against the cleaned path including the query string ([`clean_path`]).
//! - `subject`: a string or a list; a list item is a string (OR) or a list (AND) of `user:` and `group:`.
//! - `networks`: CIDRs, or names from `networks`. `methods`: HTTP methods.
//! - Nobody signed in yet: a rule with a subject counts as matching, since signing in may make it so.
//!
//! FAIL CLOSED: a field this does not implement refuses to load. Ignoring a criterion would make a
//! rule match more than was written.

use std::collections::HashMap;
use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use regex::Regex;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    Bypass,
    OneFactor,
    TwoFactor,
    Deny,
}

impl Policy {
    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "bypass" => Self::Bypass,
            "one_factor" => Self::OneFactor,
            "two_factor" => Self::TwoFactor,
            "deny" => Self::Deny,
            _ => bail!("unknown policy {s:?}"),
        })
    }
}

#[derive(Debug, Clone)]
enum DomainPat {
    Exact(String),
    /// `*.example.com` stored as `.example.com`.
    Suffix(String),
}

impl DomainPat {
    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(d) => host == d,
            Self::Suffix(s) => host.len() > s.len() && host.ends_with(s.as_str()),
        }
    }
}

#[derive(Debug, Clone)]
enum Subject {
    User(String),
    Group(String),
    /// `oauth2:client:…`: a token is never an OAuth client.
    Never,
}

#[derive(Debug, Clone)]
struct Rule {
    domains: Vec<DomainPat>,
    resources: Vec<Regex>,
    /// OR of ANDs; empty = any subject.
    subjects: Vec<Vec<Subject>>,
    networks: Vec<IpNet>,
    methods: Vec<String>,
    policy: Policy,
}

/// The path + query the way Authelia 4.39 matches `resources` (`utils.URLPathFullClean`):
/// the path percent-decoded and `path.Clean`ed (Go semantics), a trailing `/` kept, the raw
/// query appended. `None` for malformed percent-encoding (Go's url.Parse refuses it).
pub fn clean_path(path_query: &str) -> Option<String> {
    let (raw_path, query) = match path_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_query, None),
    };
    let decoded = percent_decode(raw_path)?;
    let trailing = decoded.len() > 1 && decoded.ends_with('/');
    let mut out = if decoded.len() <= 1 {
        decoded.clone()
    } else {
        go_clean(&decoded)
    };
    if out.is_empty() {
        out.push('/');
    }
    if trailing && out != "/" {
        out.push('/');
    }
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        out.push('?');
        out.push_str(q);
    }
    Some(out)
}

/// Where cleaning would leave another path than the app may read: `..` (also `%2e%2e`, `..;x` or behind an
/// encoded slash), a `#`, or a backslash. No browser sends these.
pub fn ambiguous(path_query: &str) -> bool {
    let path = path_query.split('?').next().unwrap_or_default();
    let Some(decoded) = percent_decode(path) else {
        return true;
    };
    let up = |s: &str| matches!(s.split(';').next(), Some("." | ".."));
    path.contains(['#', '\\']) || decoded.split(['/', '\\']).any(up)
}

/// `None`: a `%` without two hex digits, or no UTF-8.
pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            // `+1` is a number too.
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Go's `path.Clean` for a rooted path: collapse `//`, drop `.`, resolve `..` (never above `/`).
fn go_clean(p: &str) -> String {
    let rooted = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    let joined = parts.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

/// What somebody has proved in this session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proof {
    None,
    One,
    Two,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Open,
    SignIn,
    SecondFactor,
    Refuse,
}

/// What is being asked: by whom, and for what.
pub struct Ask<'a> {
    /// Nobody has signed in: `None`, and no groups.
    pub user: Option<&'a str>,
    pub groups: &'a [String],
    /// Lowercase, no port.
    pub host: &'a str,
    /// Path plus `?query` when there is one.
    pub path_query: &'a str,
    pub method: &'a str,
    pub ip: IpAddr,
}

#[derive(Debug, Clone)]
pub struct Rules {
    default: Policy,
    rules: Vec<Rule>,
}

impl Rules {
    /// `{"default_policy": …, "networks": […], "rules": […]}`
    pub fn parse(ac: &Value) -> Result<Self> {
        let map = ac.as_object().context("the rules must be an object")?;
        for key in map.keys() {
            if !["default_policy", "networks", "rules"].contains(&key.as_str()) {
                bail!("{key:?} is not supported (refusing rather than ignoring it)");
            }
        }
        let mut named: HashMap<String, Vec<IpNet>> = HashMap::new();
        for n in list(ac.get("networks")).context("networks")? {
            let name = n.get("name").and_then(Value::as_str);
            let name = name.context("networks[].name")?.to_string();
            let nets = cidrs(n.get("networks").context("networks[].networks")?)?;
            if named.insert(name.clone(), nets).is_some() {
                bail!("the network {name:?} is there twice");
            }
        }
        let default = match ac.get("default_policy").and_then(Value::as_str) {
            Some(p) => Policy::parse(p)?,
            None => Policy::Deny,
        };
        let rules = list(ac.get("rules"))
            .context("rules")?
            .iter()
            .enumerate()
            .map(|(i, r)| rule(r, &named).with_context(|| format!("rules[{i}]")))
            .collect::<Result<_>>()?;
        Ok(Self { default, rules })
    }

    /// The first rule that matches, and whether it names anybody.
    pub fn policy(&self, a: &Ask) -> (Policy, bool) {
        let hit = self.rules.iter().find(|r| r.matches(a));
        hit.map_or((self.default, false), |r| (r.policy, !r.subjects.is_empty()))
    }

    /// People the rules name one by one.
    pub fn names(&self, name: &str) -> bool {
        let all = self.rules.iter().flat_map(|r| r.subjects.iter().flatten());
        let mut all = all.filter_map(|s| if let Subject::User(u) = s { Some(u) } else { None });
        all.any(|u| u.eq_ignore_ascii_case(name))
    }

    /// Whether a rule for this group asks for both factors, somewhere else than only at these sites.
    pub fn both(&self, group: &str, but: &[&str]) -> bool {
        let there = |r: &Rule| {
            let one = |d: &DomainPat| matches!(d, DomainPat::Exact(d) if but.contains(&&d[..]));
            !r.domains.is_empty() && r.domains.iter().all(one)
        };
        let mut all = self.rules.iter();
        all.any(|r| r.policy == Policy::TwoFactor && r.is_for(group) && !there(r))
    }

    /// Whether a rule for this group opens something at this site.
    pub fn reaches(&self, group: &str, host: &str) -> bool {
        let mut all = self.rules.iter();
        all.any(|r| r.policy != Policy::Deny && r.is_for(group) && r.domains.iter().any(|d| d.matches(host)))
    }

    /// What to do with a request by somebody who has proved this much.
    pub fn answer(&self, a: &Ask, proof: Proof) -> Answer {
        let (policy, names_somebody) = self.policy(a);
        // Whoever gives no name has proved nothing, whatever the caller says.
        let proof = if a.user.is_none() { Proof::None } else { proof };
        match policy {
            Policy::Bypass => Answer::Open,
            // Somebody else may be allowed: ask who it is before refusing.
            Policy::Deny if proof == Proof::None && names_somebody => Answer::SignIn,
            Policy::Deny => Answer::Refuse,
            Policy::OneFactor if proof >= Proof::One => Answer::Open,
            Policy::TwoFactor if proof >= Proof::Two => Answer::Open,
            Policy::TwoFactor if proof == Proof::One => Answer::SecondFactor,
            Policy::OneFactor | Policy::TwoFactor => Answer::SignIn,
        }
    }
}

impl Rule {
    fn is_for(&self, group: &str) -> bool {
        let mut all = self.subjects.iter().flatten();
        all.any(|s| matches!(s, Subject::Group(g) if g.eq_ignore_ascii_case(group)))
    }

    fn matches(&self, a: &Ask) -> bool {
        (self.domains.is_empty() || self.domains.iter().any(|d| d.matches(a.host)))
            && (self.resources.is_empty() || self.resources.iter().any(|r| r.is_match(a.path_query)))
            && (self.methods.is_empty() || self.methods.iter().any(|m| m == a.method))
            && (self.networks.is_empty() || self.networks.iter().any(|n| n.contains(&a.ip)))
            && (self.subjects.is_empty()
                || a.user.is_none()
                || self
                    .subjects
                    .iter()
                    .any(|all| all.iter().all(|s| subject_matches(s, a))))
    }
}

fn subject_matches(s: &Subject, a: &Ask) -> bool {
    match s {
        // Case-insensitive, as Authelia compares them.
        Subject::User(u) => a.user.is_some_and(|x| u.eq_ignore_ascii_case(x)),
        Subject::Group(g) => a.groups.iter().any(|x| x.eq_ignore_ascii_case(g)),
        Subject::Never => false,
    }
}

fn rule(r: &Value, named: &HashMap<String, Vec<IpNet>>) -> Result<Rule> {
    for key in r.as_object().context("a rule must be an object")?.keys() {
        match key.as_str() {
            "domain" | "policy" | "subject" | "networks" | "resources" | "methods" => {}
            other => {
                bail!("rule field {other:?} is not supported (refusing rather than ignoring it)")
            }
        }
    }
    // Left out means "any"; there but empty is a mistake, and would mean "any" too.
    for (key, v) in r.as_object().into_iter().flatten() {
        let none = |v: &Value| v.is_null() || v.as_array().is_some_and(Vec::is_empty) || v.as_str() == Some("");
        if none(v) || v.as_array().is_some_and(|a| a.iter().any(none)) {
            bail!("rule field {key:?} is empty: leave it out if it does not matter");
        }
    }
    let policy = Policy::parse(r.get("policy").and_then(Value::as_str).context("policy")?)?;
    let domains = strings(r.get("domain"))?
        .into_iter()
        .map(|d| {
            let d = d.to_ascii_lowercase();
            if d.contains('{') {
                bail!("domain placeholders ({d}) are not supported");
            }
            Ok(match d.strip_prefix('*') {
                Some(rest) if rest.starts_with('.') => DomainPat::Suffix(rest.to_string()),
                Some(_) => bail!("unsupported wildcard domain {d}"),
                None => DomainPat::Exact(d),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // Authelia refuses a rule without a domain; here it would mean "every host".
    if domains.is_empty() {
        bail!("a rule without `domain` (Authelia refuses to load one)");
    }
    let resources = strings(r.get("resources"))?
        .iter()
        .map(|re| Regex::new(re).with_context(|| format!("resources regex {re:?}")))
        .collect::<Result<_>>()?;
    let methods = strings(r.get("methods"))?
        .into_iter()
        .map(|m| m.to_ascii_uppercase())
        .collect();
    let mut networks = Vec::new();
    for n in strings(r.get("networks"))? {
        match named.get(&n) {
            Some(list) if list.is_empty() => bail!("network {n:?} has no addresses"),
            Some(list) => networks.extend(list.iter().copied()),
            None => networks.push(cidr(&n).with_context(|| format!("network {n:?} is neither a name nor a CIDR"))?),
        }
    }
    let subjects = match r.get("subject") {
        None => Vec::new(),
        Some(Value::String(s)) => vec![vec![subject(s)?]],
        Some(Value::Array(items)) => items
            .iter()
            .map(|it| match it {
                Value::String(s) => Ok(vec![subject(s)?]),
                Value::Array(all) => all
                    .iter()
                    .map(|x| subject(x.as_str().context("subject entries are strings")?))
                    .collect(),
                _ => bail!("subject entries are strings or lists of strings"),
            })
            .collect::<Result<_>>()?,
        Some(_) => bail!("subject must be a string or a list"),
    };
    // Nobody signed in counts as matching a subject, so this would open the site to everybody.
    if policy == Policy::Bypass && !subjects.is_empty() {
        bail!("`bypass` for named people opens it to everybody: use one_factor");
    }
    Ok(Rule {
        domains,
        resources,
        subjects,
        networks,
        methods,
        policy,
    })
}

fn subject(s: &str) -> Result<Subject> {
    if let Some(u) = s.strip_prefix("user:") {
        Ok(Subject::User(u.to_string()))
    } else if let Some(g) = s.strip_prefix("group:") {
        Ok(Subject::Group(g.to_string()))
    } else if s.starts_with("oauth2:client:") {
        Ok(Subject::Never)
    } else {
        bail!("unsupported subject {s:?}")
    }
}

/// A string or a list of strings (Authelia accepts both); absent = empty.
fn strings(v: Option<&Value>) -> Result<Vec<String>> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| i.as_str().map(String::from).context("expected a string"))
            .collect(),
        Some(_) => bail!("expected a string or a list of strings"),
    }
}

fn list(v: Option<&Value>) -> Result<&[Value]> {
    match v {
        None => Ok(&[]),
        Some(v) => Ok(v.as_array().context("must be a list")?),
    }
}

fn cidrs(v: &Value) -> Result<Vec<IpNet>> {
    strings(Some(v))?.iter().map(|s| cidr(s)).collect()
}

/// `10.0.0.0/8`, or a bare address as a single-host network.
fn cidr(s: &str) -> Result<IpNet> {
    s.parse::<IpNet>()
        .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
        .with_context(|| format!("{s:?} is not a network"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rules() -> Rules {
        let v = serde_json::from_str(include_str!("../examples/rules.json")).unwrap();
        Rules::parse(&v).unwrap()
    }

    /// `who`: "name group group", or "" for nobody.
    fn ask(who: &str, proof: Proof, method: &str, host: &str, path: &str, ip: &str) -> Answer {
        let mut w = who.split_whitespace();
        let user = w.next();
        let groups: Vec<String> = w.map(String::from).collect();
        let a = Ask {
            user,
            groups: &groups,
            host,
            path_query: path,
            method,
            ip: ip.parse().unwrap(),
        };
        rules().answer(&a, proof)
    }

    const OUT: &str = "203.0.113.7";
    const HOME: &str = "192.0.2.20";
    const GATEWAY: &str = "192.0.2.1";

    #[test]
    fn who_gets_in() {
        use Answer::*;
        use Proof::{None as N, One, Two};
        for (who, proof, host, path, ip, want) in [
            ("", N, "files.example.com", "/", OUT, SignIn),
            ("bob user", One, "files.example.com", "/", OUT, SecondFactor),
            ("bob user", Two, "files.example.com", "/", OUT, Open),
            ("guest", Two, "files.example.com", "/", OUT, Refuse),
            ("bob user", Two, "example.com", "/", OUT, Refuse),
            ("bob user", Two, "a.b.example.com", "/", OUT, Open),
            // Administrators only.
            ("", N, "cockpit.example.com", "/", OUT, SignIn),
            ("bob user", Two, "cockpit.example.com", "/", OUT, Refuse),
            ("bob user", Two, "cockpit.example.com", "/", HOME, Refuse),
            ("root admin", One, "cockpit.example.com", "/", HOME, SecondFactor),
            ("root admin", Two, "cockpit.example.com", "/", HOME, Open),
            // A group AND a name.
            ("alice admin", Two, "files.example.com", "/admin/x", OUT, Open),
            ("root admin", Two, "files.example.com", "/admin", OUT, Refuse),
            ("bob user", Two, "files.example.com", "/administrator", OUT, Open),
            // At home, except through the router's own address.
            ("", N, "files.example.com", "/", HOME, Open),
            ("", N, "files.example.com", "/", GATEWAY, Refuse),
            ("bob user", Two, "files.example.com", "/", GATEWAY, Refuse),
            ("", N, "auth.example.com", "/", GATEWAY, Open),
            ("ana friends", One, "photos.example.com", "/", OUT, Open),
        ] {
            let got = ask(who, proof, "GET", host, path, ip);
            assert_eq!(got, want, "{who:?} {proof:?} {host}{path} {ip}");
        }
        let post = ask("ana friends", One, "POST", "photos.example.com", "/", OUT);
        assert_eq!(post, Refuse);
    }

    #[test]
    fn no_name_no_proof() {
        let a = ask("", Proof::Two, "GET", "files.example.com", "/", OUT);
        assert_eq!(a, Answer::SignIn);
    }

    #[test]
    fn paths() {
        let c = |s: &str| clean_path(s);
        assert_eq!(c("/").as_deref(), Some("/"));
        assert_eq!(c("/?a=1").as_deref(), Some("/?a=1"));
        assert_eq!(c("/%61dmin").as_deref(), Some("/admin"));
        assert_eq!(c("/x/../admin").as_deref(), Some("/admin"));
        assert_eq!(c("//admin/").as_deref(), Some("/admin/"));
        assert_eq!(c("/a/./b/?q=%2F").as_deref(), Some("/a/b/?q=%2F"));
        assert_eq!(c("/../../etc").as_deref(), Some("/etc"));
        assert_eq!(c("/a%zz"), None);
        assert_eq!(c("/a%2"), None);
    }

    #[test]
    fn what_it_does_not_know_does_not_load() {
        let one = |more: Value| {
            let mut r = json!({ "domain": "a.example.com", "policy": "bypass" });
            r.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            Rules::parse(&json!({ "default_policy": "deny", "rules": [r] }))
        };
        assert!(one(json!({})).is_ok());
        for bad in [
            json!({ "query": [[{ "key": "a" }]] }),
            json!({ "domain_regex": "^x$" }),
            json!({ "domain": [] }),
            json!({ "domain": "{user}.example.com" }),
            json!({ "domain": "*example.com" }),
            json!({ "networks": ["nowhere"] }),
            json!({ "subject": "role:x" }),
            json!({ "resources": ["("] }),
            json!({ "policy": "maybe" }),
            json!({ "subject": "user:alice" }),
        ] {
            assert!(one(bad.clone()).is_err(), "{bad}");
        }
        assert!(Rules::parse(&json!({ "rulez": [] })).is_err());
        assert!(Rules::parse(&json!([])).is_err());
        let nothing = Rules::parse(&json!({})).unwrap();
        assert_eq!(nothing.default, Policy::Deny);
    }

    #[test]
    fn empty_is_not_everybody() {
        for field in ["networks", "resources", "methods", "subject"] {
            for empty in [serde_json::json!([]), Value::Null, serde_json::json!([""])] {
                let mut r = serde_json::json!({"domain": "a.org", "policy": "one_factor"});
                r[field] = empty;
                let all = serde_json::json!({"default_policy": "deny", "rules": [r]});
                assert!(Rules::parse(&all).is_err(), "{all}");
            }
        }
    }
}
