// SPDX-License-Identifier: AGPL-3.0-or-later
//! App tokens: `lk_<id>_<secret>`, the form latchkey gave them, so those in use keep working.
//!
//! A token is a person's reach made smaller, never larger. Here its own limits are checked; the
//! caller then asks the rules whether the person themself may, with both factors.

use std::fmt;

use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use store::{Kind, OptionalExtension, Transaction, note, params};
use subtle::ConstantTimeEq;

pub const PREFIX: &str = "lk_";
const ID: usize = 12;
const SECRET: usize = 43;
pub const MOST: i64 = 50;
pub const DAYS: i64 = 365;
/// An ended one opens nothing, but can still be renewed for this long.
pub const KEPT: i64 = 30 * store::DAY;
/// Its person hears of its end this long before, and again the day before.
pub const SOON: i64 = 7 * store::DAY;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Limits {
    /// `a.example.org`, or `*.example.org`.
    pub hosts: Vec<String>,
    /// Empty: all.
    pub paths: Vec<String>,
    pub read_only: bool,
    pub home_only: bool,
    pub basic: bool,
    pub identity: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub id: String,
    pub person: String,
    pub name: String,
    pub limits: Limits,
    pub until: i64,
    pub used: Option<i64>,
}

/// Why not: for the log, and for the page that makes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum No {
    /// Malformed, unknown, a wrong secret, too old, or its person is not active.
    Unknown,
    NotAsPassword,
    Host,
    Path,
    Odd,
    ReadOnly,
    HomeOnly,
    BadName,
    BadHost,
    BadPath,
    BadDays,
    TooMany,
    /// Revoked, or ended too long ago.
    Gone,
}

impl fmt::Display for No {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for No {}

/// Id and secret of a well-formed token: exact lengths and letters, before anything is looked up.
fn parse(text: &str) -> Option<(&str, &str)> {
    let (id, secret) = text.strip_prefix(PREFIX)?.split_once('_')?;
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    let b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let good = id.len() == ID && secret.len() == SECRET && id.bytes().all(hex) && secret.bytes().all(b64);
    good.then_some((id, secret))
}

fn check_limits(l: &Limits) -> Result<(), No> {
    let label = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let host = |h: &String| {
        let bare = h.strip_prefix("*.").unwrap_or(h);
        bare.len() <= 253 && bare.contains('.') && bare.split('.').all(label)
    };
    let path = |p: &String| {
        p.starts_with('/')
            && p.len() <= 1024
            && !p.contains(char::is_whitespace)
            && !p.contains("..")
            && !p.contains('%')
    };
    if l.hosts.is_empty() || l.hosts.len() > 64 || !l.hosts.iter().all(host) {
        return Err(No::BadHost);
    }
    if l.paths.len() > 64 || !l.paths.iter().all(path) {
        return Err(No::BadPath);
    }
    Ok(())
}

/// One more that works: may they?
fn room(t: &Transaction, person: &str, now: i64) -> Result<()> {
    let q = "SELECT count(*) FROM tokens WHERE person = ?1 AND until > ?2";
    let have: i64 = t.query_row(q, params![person, now], |r| r.get(0))?;
    if have >= MOST { Err(No::TooMany.into()) } else { Ok(()) }
}

/// What to count as told already: nobody needs to hear in the same week that what they just made ends.
fn told(days: i64) -> i64 {
    match days {
        ..=1 => 2,
        2..=14 => 1,
        _ => 0,
    }
}

/// Returns the token's text: shown once, stored nowhere.
pub fn make(t: &Transaction, person: &str, name: &str, l: &Limits, days: i64, place: &str, now: i64) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(No::BadName.into());
    }
    if !(1..=DAYS).contains(&days) {
        return Err(No::BadDays.into());
    }
    check_limits(l)?;
    room(t, person, now)?;
    let (mut id, mut secret) = ([0u8; ID / 2], [0u8; 32]);
    store::random(&mut id)?;
    store::random(&mut secret)?;
    let (id, secret) = (hex::encode(id), URL_SAFE_NO_PAD.encode(secret));
    let lower = |v: &[String]| v.join("\n").to_ascii_lowercase();
    t.execute(
        "INSERT INTO tokens (id, hash, person, name, hosts, paths, read_only, home_only, basic, identity, created, until, told)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            id, store::hash(&secret), person, name, lower(&l.hosts), l.paths.join("\n"), l.read_only, l.home_only,
            l.basic, l.identity, now, now + days * store::DAY, told(days)
        ],
    )?;
    note(t, now, person, Kind::Apps, &format!("made the app token {name}"), place)?;
    Ok(format!("{PREFIX}{id}_{secret}"))
}

const COLUMNS: &str =
    "k.id, k.person, k.name, k.hosts, k.paths, k.read_only, k.home_only, k.basic, k.identity, k.until, k.used";

fn read(r: &store::sqlite::Row) -> store::sqlite::Result<Token> {
    let lines = |s: String| s.lines().map(String::from).collect();
    Ok(Token {
        id: r.get(0)?,
        person: r.get(1)?,
        name: r.get(2)?,
        limits: Limits {
            hosts: lines(r.get(3)?),
            paths: lines(r.get(4)?),
            read_only: r.get(5)?,
            home_only: r.get(6)?,
            basic: r.get(7)?,
            identity: r.get(8)?,
        },
        until: r.get(9)?,
        used: r.get(10)?,
    })
}

/// Also those that ended lately.
pub fn of(t: &Transaction, person: &str, now: i64) -> Result<Vec<Token>> {
    let q =
        format!("SELECT {COLUMNS} FROM tokens k WHERE k.person = ?1 AND k.until > ?2 ORDER BY k.created DESC, k.id");
    let mut q = t.prepare_cached(&q)?;
    let all = q.query_map(params![person, now - KEPT], read)?;
    Ok(all.collect::<Result<_, _>>()?)
}

/// The same token, for `days` from now. Its text stays as it is, so nothing changes in the app that has it.
pub fn renew(t: &Transaction, person: &str, id: &str, days: i64, place: &str, now: i64) -> Result<()> {
    if !(1..=DAYS).contains(&days) {
        return Err(No::BadDays.into());
    }
    let k = of(t, person, now)?.into_iter().find(|k| k.id == id).ok_or(No::Gone)?;
    if k.until <= now {
        room(t, person, now)?;
    }
    let q = "UPDATE tokens SET until = ?3, told = ?4 WHERE id = ?1 AND person = ?2";
    t.execute(q, params![id, person, now + days * store::DAY, told(days)])?;
    let what = format!("renewed the app token {} for {days} days", k.name);
    note(t, now, person, Kind::Apps, &what, place)
}

/// Whose tokens end soon without their having heard of it.
pub fn to_tell(t: &Transaction, now: i64) -> Result<Vec<String>> {
    let q = "SELECT DISTINCT k.person FROM tokens k JOIN people p ON p.id = k.person
             WHERE k.until > ?1 AND ((k.until <= ?1 + ?2 AND k.told < 1) OR (k.until <= ?1 + ?3 AND k.told < 2))
               AND p.state = 'active' AND (p.until IS NULL OR p.until > ?1) ORDER BY k.person";
    let mut q = t.prepare_cached(q)?;
    let all = q.query_map([now, SOON, store::DAY], |r| r.get(0))?;
    Ok(all.collect::<Result<_, _>>()?)
}

/// All of this person's that end within a week, the first to end first; from now on they have heard of them.
pub fn tell(t: &Transaction, person: &str, now: i64) -> Result<Vec<Token>> {
    let mut all = of(t, person, now)?;
    all.retain(|k| k.until > now && k.until <= now + SOON);
    all.sort_by_key(|k| k.until);
    let q = "UPDATE tokens SET told = CASE WHEN until <= ?2 + ?4 THEN 2 ELSE 1 END
             WHERE person = ?1 AND until > ?2 AND until <= ?2 + ?3";
    t.execute(q, params![person, now, SOON, store::DAY])?;
    Ok(all)
}

/// Every hour.
pub fn forget_old(t: &Transaction, now: i64) -> Result<()> {
    t.execute("DELETE FROM tokens WHERE until <= ?1", [now - KEPT])?;
    Ok(())
}

pub fn revoke(t: &Transaction, person: &str, id: &str, place: &str, now: i64) -> Result<bool> {
    let q = "DELETE FROM tokens WHERE id = ?1 AND person = ?2 RETURNING name";
    let name: Option<String> = t.query_row(q, [id, person], |r| r.get(0)).optional()?;
    if let Some(name) = &name {
        note(
            t,
            now,
            person,
            Kind::Apps,
            &format!("revoked the app token {name}"),
            place,
        )?;
    }
    Ok(name.is_some())
}

/// Whose token is it? Its person must be active: a pause stops their tokens too, without deleting them.
pub fn find(t: &Transaction, text: &str, as_password: bool, now: i64) -> Result<Result<Token, No>> {
    let Some((id, secret)) = parse(text) else {
        return Ok(Err(No::Unknown));
    };
    let q = format!(
        "SELECT {COLUMNS}, k.hash FROM tokens k JOIN people p ON p.id = k.person
         WHERE k.id = ?1 AND k.until > ?2 AND p.state = 'active' AND (p.until IS NULL OR p.until > ?2)"
    );
    let mut q = t.prepare_cached(&q)?;
    let found = q
        .query_row(params![id, now], |r| Ok((read(r)?, r.get::<_, [u8; 32]>(11)?)))
        .optional()?;
    // Compared even for an unknown id.
    let hash = found.as_ref().map_or([0; 32], |f| f.1);
    let same = bool::from(hash.ct_eq(&store::hash(secret)));
    let Some((token, _)) = found.filter(|_| same) else {
        return Ok(Err(No::Unknown));
    };
    if as_password && !token.limits.basic {
        return Ok(Err(No::NotAsPassword));
    }
    if token.used.is_none_or(|u| now - u >= 60) {
        t.execute("UPDATE tokens SET used = ?2 WHERE id = ?1", params![token.id, now])?;
    }
    Ok(Ok(token))
}

pub struct Ask<'a> {
    /// Lower case.
    pub host: &'a str,
    /// As it was sent, without the query.
    pub raw_path: &'a str,
    /// As the rules see it, without the query.
    pub clean_path: &'a str,
    pub method: &'a str,
    pub at_home: bool,
}

/// The token's own limits.
pub fn allows(l: &Limits, a: &Ask) -> Result<(), No> {
    if !l.hosts.iter().any(|h| host_matches(h, a.host)) {
        return Err(No::Host);
    }
    if odd(a.raw_path) {
        return Err(No::Odd);
    }
    if !l.paths.is_empty() && !l.paths.iter().any(|p| under(p, a.clean_path)) {
        return Err(No::Path);
    }
    if l.read_only && !["GET", "HEAD", "OPTIONS", "PROPFIND"].contains(&a.method) {
        return Err(No::ReadOnly);
    }
    if l.home_only && !a.at_home {
        return Err(No::HomeOnly);
    }
    Ok(())
}

fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix('*') {
        Some(end) => host.len() > end.len() && host.ends_with(end),
        None => host == pattern,
    }
}

/// `/api` covers `/api` and `/api/x`, not `/apix`.
fn under(prefix: &str, path: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    path.strip_prefix(p)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// A path that nginx, the rules and the app could each read differently.
pub fn odd(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    // `.` and `..`, also as `..;x`, which some servers read as `..`.
    path.split('/').any(|s| matches!(s.split(';').next(), Some("." | "..")))
        || ["#", "%2e", "%2f", "%5c", "%25", "%00", "//", "\\", "\0"]
            .iter()
            .any(|e| low.contains(e))
}

/// Methods an app might act on: the real one, and what the request asks it to be taken for.
pub fn methods<'a>(real: &'a str, overrides: impl Iterator<Item = &'a str>, query: &'a str) -> Vec<String> {
    let asked = query.split('&').filter_map(|kv| kv.split_once('='));
    // Decoded, as the app will read it; what cannot be is taken for a method nobody has.
    let plain = |s: &str| rules::percent_decode(s).unwrap_or_else(|| "?".into());
    let asked = asked.map(|(k, v)| (plain(k), plain(v)));
    let asked = asked
        .filter(|(k, _)| k.eq_ignore_ascii_case("_method") || k == "?")
        .map(|(_, v)| v);
    let mut all: Vec<String> = std::iter::once(real)
        .chain(overrides)
        .map(String::from)
        .chain(asked)
        .map(|m| m.trim().to_ascii_uppercase())
        .collect();
    all.dedup();
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use store::Store;

    fn files() -> Limits {
        Limits {
            hosts: vec!["files.example.org".into()],
            paths: vec!["/dav/".into()],
            ..Limits::default()
        }
    }

    #[test]
    fn its_limits() {
        let mut l = files();
        let ask = |l: &Limits, host, path, method, at_home| {
            allows(
                l,
                &Ask {
                    host,
                    raw_path: path,
                    clean_path: path,
                    method,
                    at_home,
                },
            )
        };
        let f = "files.example.org";
        assert_eq!(ask(&l, f, "/dav/a", "PUT", false), Ok(()));
        assert_eq!(ask(&l, f, "/dav", "GET", false), Ok(()));
        assert_eq!(ask(&l, f, "/davx", "GET", false), Err(No::Path));
        assert_eq!(ask(&l, "example.org", "/dav/", "GET", false), Err(No::Host));
        for p in [
            "/dav/../x",
            "/dav/%2E%2e/x",
            "/dav//x",
            "/dav/..;/x",
            "/dav/%252e",
            "/dav/a\\b",
        ] {
            assert_eq!(ask(&l, f, p, "GET", false), Err(No::Odd), "{p}");
        }
        l.read_only = true;
        assert_eq!(ask(&l, f, "/dav/a", "DELETE", false), Err(No::ReadOnly));
        l.home_only = true;
        assert_eq!(ask(&l, f, "/dav/a", "GET", false), Err(No::HomeOnly));
        assert_eq!(ask(&l, f, "/dav/a", "GET", true), Ok(()));
        l.hosts = vec!["*.example.org".into()];
        assert_eq!(ask(&l, f, "/dav/a", "GET", true), Ok(()));
        assert_eq!(ask(&l, "example.org", "/dav/a", "GET", true), Err(No::Host));
        assert_eq!(ask(&l, "evilexample.org", "/dav/a", "GET", true), Err(No::Host));
        assert_eq!(
            methods("get", ["DELETE"].into_iter(), "a=1&_method=put"),
            ["GET", "DELETE", "PUT"]
        );
    }

    #[test]
    fn only_well_formed_ones() {
        let s = "a".repeat(SECRET);
        assert!(parse(&format!("lk_0123456789ab_{s}")).is_some());
        assert!(parse(&format!("lk_0123456789ab_{}", "_".repeat(SECRET))).is_some());
        for bad in [
            format!("lk_0123456789AB_{s}"),
            format!("lk_0123456789a_{s}"),
            format!("lk_0123456789ab_{s}a"),
            format!("xx_0123456789ab_{s}"),
            String::new(),
        ] {
            assert_eq!(parse(&bad), None, "{bad}");
        }
        for (hosts, paths) in [
            (vec![], vec![]),
            (vec!["*"], vec![]),
            (vec!["a b.org"], vec![]),
            (vec!["org"], vec![]),
            (vec!["a.org"], vec!["dav"]),
            (vec!["a.org"], vec!["/a/../b"]),
        ] {
            let own = |v: Vec<&str>| v.into_iter().map(String::from).collect();
            assert!(
                check_limits(&Limits {
                    hosts: own(hosts),
                    paths: own(paths),
                    ..Limits::default()
                })
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn renewed_and_told_of_its_end() {
        const DAY: i64 = store::DAY;
        let s = Store::memory().unwrap();
        s.change(|t| {
            t.execute(
                "INSERT INTO people (id, name, state, created) VALUES ('a', 'ana', 'active', 0)",
                [],
            )?;
            let text = make(t, "a", "Phone", &files(), 30, "", 0)?;
            let id = of(t, "a", 0)?[0].id.clone();
            assert!(to_tell(t, 23 * DAY - 1)?.is_empty());
            assert_eq!(to_tell(t, 23 * DAY)?, ["a"], "a week before");
            assert_eq!(tell(t, "a", 23 * DAY)?.len(), 1);
            assert!(to_tell(t, 29 * DAY - 1)?.is_empty(), "once");
            assert_eq!(to_tell(t, 29 * DAY)?, ["a"], "the day before");
            tell(t, "a", 29 * DAY)?;
            assert!(to_tell(t, 29 * DAY + 1)?.is_empty());

            // Ended: it opens nothing, and comes back as it was.
            let now = 31 * DAY;
            assert!(find(t, &text, false, now)?.is_err() && to_tell(t, now)?.is_empty());
            assert!(renew(t, "b", &id, 30, "", now).is_err(), "somebody else's");
            for days in [0, 366] {
                assert!(renew(t, "a", &id, days, "", now).is_err());
            }
            renew(t, "a", &id, 30, "", now)?;
            let k = find(t, &text, false, now)?.unwrap();
            assert_eq!((k.until, k.limits), (now + 30 * DAY, files()));
            assert_eq!(to_tell(t, now + 23 * DAY)?, ["a"], "told again");
            t.execute("UPDATE people SET state = 'paused'", [])?;
            assert!(to_tell(t, now + 23 * DAY)?.is_empty());
            t.execute("UPDATE people SET state = 'active'", [])?;

            // For a week only: the mail a week before would come at once.
            renew(t, "a", &id, 7, "", now)?;
            assert!(to_tell(t, now + 1)?.is_empty());
            assert_eq!(to_tell(t, now + 6 * DAY)?, ["a"]);

            // Ended, with no place left for it.
            let later = now + 8 * DAY;
            for _ in 0..MOST {
                make(t, "a", "x", &files(), 30, "", later)?;
            }
            assert!(renew(t, "a", &id, 30, "", later).is_err());
            forget_old(t, now + 7 * DAY + KEPT)?;
            assert!(of(t, "a", later)?.iter().all(|k| k.id != id));
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn while_its_person_is_active() {
        let s = Store::memory().unwrap();
        s.change(|t| {
            t.execute(
                "INSERT INTO people (id, name, state, created) VALUES ('a', 'ana', 'active', 0)",
                [],
            )?;
            let text = make(t, "a", " Phone ", &files(), 1, "", 0)?;
            let k = find(t, &text, false, 10)?.unwrap();
            assert_eq!((&k.person[..], &k.name[..], k.limits), ("a", "Phone", files()));
            assert_eq!(of(t, "a", 10)?[0].used, Some(10));
            assert_eq!(find(t, &text, true, 10)?, Err(No::NotAsPassword));
            assert_eq!(find(t, &text, false, 86400)?, Err(No::Unknown), "too old");
            let mut wrong = text.clone();
            wrong.replace_range(text.len() - 2.., "zz");
            assert_eq!(find(t, &wrong, false, 10)?, Err(No::Unknown));
            t.execute("UPDATE people SET state = 'paused'", [])?;
            assert_eq!(find(t, &text, false, 10)?, Err(No::Unknown));
            t.execute("UPDATE people SET state = 'active'", [])?;
            assert!(!revoke(t, "b", &k.id, "", 10)? && revoke(t, "a", &k.id, "", 10)?);
            assert_eq!(find(t, &text, false, 10)?, Err(No::Unknown));
            assert!(
                make(t, "a", "x", &files(), 366, "", 0).is_err() && make(t, "a", "\n", &files(), 1, "", 0).is_err()
            );
            for _ in 0..MOST {
                make(t, "a", "x", &files(), 1, "", 0)?;
            }
            assert!(make(t, "a", "x", &files(), 1, "", 0).is_err());
            Ok(())
        })
        .await
        .unwrap();
    }
}
