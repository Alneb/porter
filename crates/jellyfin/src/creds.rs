// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a Jellyfin client says about itself: its tokens and its device.
//!
//! Clients put the token in one of six places. ALL of them are collected and every one must
//! be known: a valid token beside a stolen one would otherwise carry the stolen one past.

use std::borrow::Cow;

use axum::http::HeaderMap;

/// The device identity of `Authorization: MediaBrowser Client="…", Device="…", …`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    pub client: String,
    pub device: String,
    pub id: String,
    pub version: String,
}

impl Device {
    /// The header that makes Jellyfin see this device. It refuses an empty field, so a
    /// missing one is filled in.
    pub fn header(&self) -> String {
        let f = |v: &str| encode(if v.trim().is_empty() { "Unknown" } else { v });
        format!(
            "MediaBrowser Client=\"{}\", Device=\"{}\", DeviceId=\"{}\", Version=\"{}\"",
            f(&self.client),
            f(&self.device),
            f(&self.id),
            f(&self.version)
        )
    }
}

fn encode(s: &str) -> String {
    use std::fmt::Write;
    s.bytes().fold(String::new(), |mut o, b| {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(char::from(b));
        } else {
            let _ = write!(o, "%{b:02X}");
        }
        o
    })
}

/// The `key="value"` pairs after the `MediaBrowser` (or `Emby`) scheme, read exactly as
/// Jellyfin reads them (`AuthorizationContext.GetParts`), odd quoting included: a token it
/// finds and this misses would pass unseen beside a known one.
fn pairs(header: &str) -> Vec<(String, String)> {
    let Some((scheme, rest)) = header.split_once(' ') else {
        return Vec::new();
    };
    if !scheme.eq_ignore_ascii_case("mediabrowser") && !scheme.eq_ignore_ascii_case("emby") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let (mut quoted, mut start, mut key) = (false, 0, String::new());
    let value = |v: &str| unescape(v.trim_matches('"'));
    for (i, c) in rest.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                if start < i {
                    out.push((std::mem::take(&mut key), value(&rest[start..i])));
                }
                start = i + 1;
            }
            '=' if !quoted => {
                key = rest[start..i].trim().to_ascii_lowercase();
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < rest.len() {
        out.push((key, value(&rest[start..])));
    }
    out
}

/// Percent-decoding as .NET does it: `+` is a space, a broken escape stays as it is.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |i: usize| b.get(i).and_then(|c| char::from(*c).to_digit(16));
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let escaped = (b[i] == b'%')
            .then(|| Some(hex(i + 1)? * 16 + hex(i + 2)?))
            .flatten()
            .and_then(|v| u8::try_from(v).ok());
        out.push(match (escaped, b[i]) {
            (Some(v), _) => v,
            (None, b'+') => b' ',
            (None, c) => c,
        });
        i += if escaped.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The query's parameters. Jellyfin also decodes a query that arrives wholly encoded, as one
/// name with no value (`UrlDecodeQueryFeature`), so a name holding `=` is read again.
fn params(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for kv in query.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let k = unescape(k);
        if k.contains('=') {
            out.extend(
                k.split('&')
                    .filter_map(|p| p.split_once('='))
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string())),
            );
        }
        out.push((k.to_ascii_lowercase(), unescape(v)));
    }
    out
}

const AUTH_HEADERS: [&str; 2] = ["authorization", "x-emby-authorization"];
const TOKEN_HEADERS: [&str; 2] = ["x-emby-token", "x-mediabrowser-token"];

/// Read as bytes: a device may be called "Móvil", and Jellyfin reads UTF-8.
fn values<'a>(h: &'a HeaderMap, names: &'a [&str]) -> impl Iterator<Item = Cow<'a, str>> {
    names
        .iter()
        .flat_map(|n| h.get_all(*n))
        .map(|v| String::from_utf8_lossy(v.as_bytes()))
}

/// Every token in the request, each once.
pub fn tokens(h: &HeaderMap, query: &str) -> Vec<String> {
    let mut out: Vec<String> = values(h, &AUTH_HEADERS)
        .flat_map(|v| pairs(&v))
        .filter(|(k, _)| k == "token")
        .map(|(_, v)| v)
        .chain(values(h, &TOKEN_HEADERS).map(|v| v.trim().to_string()))
        .chain(
            params(query)
                .into_iter()
                .filter(|(k, _)| k == "apikey" || k == "api_key")
                .map(|(_, v)| v),
        )
        .filter(|t| !t.is_empty())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// What a client says about itself, kept to a length. The same everywhere, or one device would count as two.
pub fn short(said: &str) -> String {
    said.chars().take(200).collect()
}

pub fn device(h: &HeaderMap) -> Device {
    let all: Vec<_> = values(h, &AUTH_HEADERS).flat_map(|v| pairs(&v)).collect();
    let get = |k: &str| {
        all.iter()
            .find(|(n, v)| n == k && !v.is_empty())
            .map(|(_, v)| short(v))
            .unwrap_or_default()
    };
    Device {
        client: get("client"),
        device: get("device"),
        id: get("deviceid"),
        version: get("version"),
    }
}

/// Is this page load a real browser, not an app that shows Jellyfin's pages itself?
///
/// Only decides which sign-in page appears, never whether someone gets in. Unsure means no:
/// an app sent to another site's login page cannot come back.
pub fn is_browser(h: &HeaderMap) -> bool {
    let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).unwrap_or("");
    let ua = get("user-agent").to_ascii_lowercase();
    // A top-level page load: an iframe (the LG TV app) says "iframe".
    let page = get("sec-fetch-dest") == "document" && get("sec-fetch-mode") == "navigate";
    // Android web views name the app here; browsers never send it.
    let embedded = h.contains_key("x-requested-with");
    // iOS web views lack "Safari/"; Android's say "; wv)"; Qt, Electron and TVs name themselves.
    let engine = ua.contains("safari/") || ua.contains("firefox/");
    let app = [
        "; wv)",
        "jellyfin",
        "qtwebengine",
        "electron",
        "cef",
        "web0s",
        "webos",
        "tizen",
        "smart-tv",
        "smarttv",
        "aft",
        "crkey",
    ]
    .iter()
    .any(|m| ua.contains(m));
    page && !embedded && engine && !app
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(*k, v.parse().unwrap());
        }
        m
    }

    #[test]
    fn finds_every_token() {
        let m = h(&[
            (
                "authorization",
                r#"MediaBrowser Client="Fin, amp", Token="aa", DeviceId="d=1""#,
            ),
            ("x-emby-authorization", "Emby Token=bb, Client=x"),
            ("x-emby-token", "cc"),
            ("x-mediabrowser-token", "aa"),
        ]);
        assert_eq!(
            tokens(&m, "a=1&ApiKey=dd&API%5FKEY=ee&api_key="),
            ["aa", "bb", "cc", "dd", "ee"]
        );
        assert_eq!(
            tokens(&h(&[("authorization", "Basic Token=\"aa\"")]), ""),
            Vec::<String>::new()
        );
        assert_eq!(
            tokens(&h(&[("authorization", "MediaBrowser Token=\"\"")]), ""),
            Vec::<String>::new()
        );
    }

    /// Each of these hid a second token from the gate that Jellyfin itself read.
    #[test]
    fn finds_what_jellyfin_finds() {
        let auth = |v: &[u8]| {
            let mut m = HeaderMap::new();
            m.insert("authorization", axum::http::HeaderValue::from_bytes(v).unwrap());
            tokens(&m, "")
        };
        assert_eq!(auth(br#"MediaBrowser Device="a"b, Token="xx""#), ["xx"]);
        assert_eq!(auth("MediaBrowser Device=\"Móvil\", Token=\"xx\"".as_bytes()), ["xx"]);
        assert_eq!(auth(b"MediaBrowser Device=\"\xff\", Token=\"xx\""), ["xx"]);
        assert_eq!(auth(br#"MediaBrowser Token="%78x", Token=yy"#), ["xx", "yy"]);
        // Inside quotes it is a name, for Jellyfin too.
        assert_eq!(auth(br#"MediaBrowser Device="a, Token=xx""#), [""; 0]);
        let query = |q: &str| tokens(&HeaderMap::new(), q);
        assert_eq!(query("ApiKey%3Dxx"), ["xx"]);
        assert_eq!(query("a%3D1%26api%5fkey%3Dxx"), ["xx"]);
        assert_eq!(query("%zz=1&ApiKey=x%78"), ["xx"]);
    }

    #[test]
    fn device_round_trips() {
        let d = device(&h(&[(
            "authorization",
            r#"MediaBrowser Client="Finamp", Device="Ana%27s%20phone", DeviceId="d,1", Version="1.0""#,
        )]));
        assert_eq!((d.device.as_str(), d.id.as_str()), ("Ana's phone", "d,1"));
        let back = device(&h(&[("authorization", &d.header())]));
        assert_eq!(back, d);
        assert!(Device::default().header().contains("Device=\"Unknown\""));
    }

    #[test]
    fn tells_browsers_from_apps() {
        let page = |ua: &str, dest: &str| {
            is_browser(&h(&[
                ("user-agent", ua),
                ("sec-fetch-dest", dest),
                ("sec-fetch-mode", "navigate"),
            ]))
        };
        let chrome =
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36";
        assert!(page(chrome, "document"));
        assert!(page(
            "Mozilla/5.0 (X11; Linux x86_64; rv:161.0) Gecko/20100101 Firefox/161.0",
            "document"
        ));
        assert!(!page(chrome, "iframe"));
        assert!(!page(
            "Mozilla/5.0 (Linux; Android 14; Pixel; wv) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36",
            "document"
        ));
        assert!(!page(
            "Mozilla/5.0 (Web0S; Linux/SmartTV) AppleWebKit/537.36 Chrome/94 Safari/537.36",
            "document"
        ));
        assert!(!page(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
            "document"
        ));
        assert!(!is_browser(&h(&[("user-agent", chrome)])));
        let mut m = h(&[
            ("user-agent", chrome),
            ("sec-fetch-dest", "document"),
            ("sec-fetch-mode", "navigate"),
        ]);
        m.insert("x-requested-with", "org.jellyfin.mobile".parse().unwrap());
        assert!(!is_browser(&m));
    }
}
