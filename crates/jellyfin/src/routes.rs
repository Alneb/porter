// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who may call a Jellyfin route, decided from `routes.txt` (Jellyfin's own API list).
//!
//! Anything the list does not name needs a token, so a route added by an update or a
//! plugin is closed to strangers by default. The path is read the way Jellyfin's web
//! server reads it: split on `/` first, then percent-decoded, case-insensitive.

use std::sync::LazyLock;

/// What a request must bring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Nothing: the web client's files.
    Open,
    /// Pictures and streams, which Jellyfin serves without a token: a token or a lease.
    Media,
    /// Any issued token.
    User,
    /// An issued token AND an administration network.
    Admin,
    /// Never let through: nobody may, or the gate answers it itself (`front`, signing in).
    Refused,
}

/// Ordered by how specific it is: the router prefers a literal segment to a parameter.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Seg {
    Any,
    /// `stream.{container}`
    Prefix(String),
    Literal(String),
}

impl Seg {
    fn parse(s: &str) -> Seg {
        match s.split_once('{') {
            None => Seg::Literal(s.to_ascii_lowercase()),
            Some(("", _)) => Seg::Any,
            Some((p, _)) => Seg::Prefix(p.to_ascii_lowercase()),
        }
    }

    fn matches(&self, s: &str) -> bool {
        match self {
            Seg::Any => true,
            Seg::Prefix(p) => s.len() > p.len() && s.starts_with(p.as_str()),
            Seg::Literal(l) => l == s,
        }
    }
}

struct Route {
    access: Access,
    method: &'static str,
    segs: Vec<Seg>,
}

// The list is part of the program, and a test reads all of it.
#[allow(clippy::panic)]
static ROUTES: LazyLock<Vec<Route>> = LazyLock::new(|| {
    include_str!("routes.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let mut f = l.splitn(3, ' ');
            let (Some(kind), Some(method), Some(path)) = (f.next(), f.next(), f.next()) else {
                panic!("routes.txt: bad line {l:?}");
            };
            let access = match kind {
                // The proxy sends these to the gate itself; one that it did not goes nowhere.
                "own" => Access::Refused,
                "media" => Access::Media,
                "user" => Access::User,
                "admin" => Access::Admin,
                "refused" => Access::Refused,
                k => panic!("routes.txt: unknown kind {k:?}"),
            };
            let segs = path.split('/').skip(1).map(Seg::parse).collect();
            Route { access, method, segs }
        })
        .collect()
});

/// The path's segments, lowercase and decoded, or `None` for one that could be read two
/// ways: a dot segment (however encoded), a backslash, a control character, bad encoding.
pub fn segments(path: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for raw in path.strip_prefix('/')?.split('/') {
        let s = decode(raw)?;
        if s == "." || s == ".." || s.contains('\\') || s.chars().any(char::is_control) {
            return None;
        }
        // `/%2e%2e%2fUsers`: an encoded slash may sit inside a name (AC%2FDC), not a traversal.
        if s.split('/').any(|p| p == "..") {
            return None;
        }
        if !s.is_empty() {
            out.push(s.to_lowercase());
        }
    }
    // Emby's old prefixes name the same routes.
    if out.first().is_some_and(|s| s == "emby" || s == "mediabrowser") {
        out.remove(0);
    }
    Some(out)
}

/// Percent-decoding once; `None` for a broken escape or invalid UTF-8.
pub fn decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        if c != b'%' {
            out.push(c);
            continue;
        }
        let hex = |c: u8| char::from(c).to_digit(16);
        let v = hex(b.next()?)? * 16 + hex(b.next()?)?;
        out.push(u8::try_from(v).ok()?);
    }
    String::from_utf8(out).ok()
}

/// What `method path` needs. `path` is raw, without the query.
pub fn classify(method: &str, path: &str) -> Access {
    let Some(segs) = segments(path) else {
        return Access::Refused;
    };
    // A CORS preflight never carries a credential and answers nothing but headers.
    if method == "OPTIONS" {
        return Access::Open;
    }
    let first = segs.first().map_or("", String::as_str);
    // The web client is static files, with plain names; only its plugin settings pages are routes. A letter that
    // merely looks like one of theirs must not hide them.
    let static_file = matches!(method, "GET" | "HEAD")
        && match first {
            "" => true,
            "favicon.ico" | "robots.txt" => segs.len() == 1,
            "web" => !segs
                .get(1)
                .is_some_and(|s| !s.is_ascii() || s.starts_with("configurationpage")),
            _ => false,
        };
    if static_file {
        return Access::Open;
    }
    let find = |method: &str| {
        ROUTES
            .iter()
            .filter(|r| r.method == method && r.segs.len() == segs.len())
            .filter(|r| r.segs.iter().zip(&segs).all(|(p, s)| p.matches(s)))
            .max_by(|a, b| a.segs.cmp(&b.segs))
            .map(|r| r.access)
    };
    find(method)
        .or_else(|| (method == "HEAD").then(|| find("GET")).flatten())
        .unwrap_or(Access::User)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_classifies_itself() {
        // Every listed route, with its parameters filled in, gets its own class back.
        for r in ROUTES.iter() {
            let path: String = r
                .segs
                .iter()
                .map(|s| match s {
                    Seg::Any => "/x9".to_string(),
                    Seg::Prefix(p) => format!("/{p}x9"),
                    Seg::Literal(l) => format!("/{l}"),
                })
                .collect();
            assert_eq!(classify(r.method, &path), r.access, "{} {path}", r.method);
        }
        assert!(ROUTES.len() > 350);
    }

    #[test]
    fn known_routes() {
        use Access::*;
        for (m, p, want) in [
            ("GET", "/", Open),
            ("GET", "/web/index.html", Open),
            ("GET", "/web/ConfigurationPages", Admin),
            ("GET", "/web/configurationpage", Admin),
            ("GET", "/web/conf%C4%B1gurationpage", User),
            ("POST", "/web/index.html", User),
            ("GET", "/System/Info/Public", Refused),
            ("get", "/System/Info/Public", User), // methods are case-sensitive
            ("GET", "/System/Info", User),
            ("GET", "/system/configuration/network", User),
            ("POST", "/System/Configuration", Admin),
            ("GET", "/emby/Auth/Keys", Admin),
            ("GET", "//Auth//Keys/", Admin),
            ("GET", "/Auth/%4Beys", Admin),
            ("GET", "/Items/abc/Images/Primary", Media),
            ("HEAD", "/Videos/abc/stream.mkv", Media),
            ("GET", "/Users/abc/Images/Primary", Media),
            ("POST", "/Users/abc/Images/Primary", User),
            ("GET", "/Artists/AC%2FDC/Images/Primary/0", Media),
            ("POST", "/Items/abc/Images/Primary", Admin),
            ("POST", "/Users/ForgotPassword", Refused),
            ("GET", "/socket", User),
            ("GET", "/sso/OID/start/authelia", User),
            ("GET", "/some/new/route", User),
            ("OPTIONS", "/Users", Open),
        ] {
            assert_eq!(classify(m, p), want, "{m} {p}");
        }
    }

    #[test]
    fn ambiguous_paths_are_refused() {
        for p in [
            "/web/../Users",
            "/web/%2e%2e/Users",
            "/web/.%2E/Users",
            "/web/%2e%2e%2fUsers",
            "/web/..%5cUsers",
            "/web/\\..\\Users",
            "/web/%00",
            "/web/%zz",
            "/web/%",
            "Users",
            "",
        ] {
            assert_eq!(classify("GET", p), Access::Refused, "{p}");
        }
    }
}
