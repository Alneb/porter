// SPDX-License-Identifier: AGPL-3.0-or-later
//! `porter jellyfin-report`: reads the gate's own log and says, before `enforce = true`,
//! who would have been refused and why. Client text is masked: no token gets out this way.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::io::BufRead;
use std::net::IpAddr;

use crate::net::home;

/// Lines shown per list; the rest is counted.
const ROWS: usize = 15;

#[derive(Default)]
struct Seen {
    times: u32,
    first: String,
    last: String,
    /// Reason and route → times.
    what: BTreeMap<(String, String), u32>,
}

#[derive(Default)]
struct Report {
    first: String,
    last: String,
    /// Address → who signed in there.
    people: HashMap<IpAddr, BTreeSet<String>>,
    /// Address and app → what was refused.
    refused: BTreeMap<(IpAddr, String), Seen>,
    /// Password sign-ins that will need a code, by person.
    passwords: BTreeMap<String, u32>,
    enforcing: bool,
}

/// One log line: the time (when the journal put one in front), the message, its fields.
struct Line<'a> {
    at: &'a str,
    message: &'a str,
    fields: HashMap<&'a str, String>,
}

fn parse(line: &str) -> Option<Line<'_>> {
    let (before, rest) = line.split_once(" gate: ")?;
    let at = before.split_whitespace().next().unwrap_or("");
    let at = if at.starts_with("20") {
        at.get(..10).unwrap_or("")
    } else {
        ""
    };
    let start = [" ip=", " user="].iter().filter_map(|k| rest.find(k)).min()?;
    let (message, mut rest) = rest.split_at(start);
    let mut fields = HashMap::new();
    while let Some((key, after)) = rest.trim_start().split_once('=') {
        // Text from clients is quoted and escaped by the logger, so it cannot pose as a field.
        let end = match after.strip_prefix('"') {
            Some(q) => 2 + closing_quote(q)?,
            None => after.find(' ').unwrap_or(after.len()),
        };
        let value = after[..end].trim_matches('"');
        fields.entry(key).or_insert_with(|| value.to_string());
        rest = &after[end..];
    }
    Some(Line { at, message, fields })
}

fn closing_quote(s: &str) -> Option<usize> {
    let mut escaped = false;
    s.char_indices().find_map(|(i, c)| {
        let end = c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        end.then_some(i)
    })
}

/// A route without its ids: `/Items/{id}/Images/Primary`.
fn shape(path: &str) -> String {
    let plain = |s: &str| {
        let digits = s.bytes().filter(u8::is_ascii_digit).count();
        let hex = s.len() >= 12 && s.bytes().all(|b| b.is_ascii_hexdigit());
        s.len() <= 32 && digits <= 3 && !hex && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    let parts: Vec<_> = path
        .split('/')
        .take(8)
        .map(|s| if plain(s) { s } else { "{id}" })
        .collect();
    parts.join("/")
}

/// Client text with anything long enough to be a secret taken out.
fn mask(s: &str) -> String {
    let secret = |w: &str| w.len() >= 16 && w.bytes().any(|b| b.is_ascii_digit());
    s.split_inclusive(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .map(|w| {
            let word = w.trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            if secret(word) {
                w.replacen(word, "…", 1)
            } else {
                w.to_string()
            }
        })
        .collect()
}

impl Report {
    fn add(&mut self, line: &str) {
        let Some(l) = parse(line) else { return };
        let get = |k: &str| l.fields.get(k).map_or("", String::as_str);
        let ip = get("ip").parse::<IpAddr>().ok().map(home);
        if !l.at.is_empty() {
            if self.first.is_empty() {
                self.first = l.at.into();
            }
            self.last = l.at.into();
        }
        if l.message.starts_with("signed in (") || l.message == "adopted an existing sign-in" {
            if let Some(ip) = ip {
                self.people.entry(ip).or_default().insert(mask(get("user")));
            }
        } else if l.message == "would refuse this password sign-in" {
            *self.passwords.entry(mask(get("user"))).or_default() += 1;
        } else if let (Some(why), Some(ip)) = (l.message.strip_prefix("refused: "), ip) {
            self.enforcing |= get("enforce") == "true";
            let app = match (get("client"), get("device")) {
                ("", "") => get("agent").to_string(),
                (c, d) => format!("{c} on {d}"),
            };
            let app = if app.is_empty() { "(no name)" } else { &app };
            let s = self.refused.entry((ip, mask(app))).or_default();
            s.times += 1;
            if s.first.is_empty() {
                s.first = l.at.into();
            }
            s.last = l.at.into();
            let route = format!("{} {}", get("method"), shape(get("path")));
            *s.what.entry((why.into(), route)).or_default() += 1;
        }
    }

    fn text(&self) -> String {
        let mut o = String::new();
        let total: u32 = self.refused.values().map(|s| s.times).sum();
        let verb = if self.enforcing {
            "were (or would have been)"
        } else {
            "would have been"
        };
        let _ = writeln!(
            o,
            "Jellyfin gate, {} to {}: {total} requests {verb} refused.",
            or_unknown(&self.first),
            or_unknown(&self.last)
        );
        // Somebody signs in from there, or an app offered a token that is no longer good.
        let known = |why: &str| why == "unknown token" || why.ends_with("at home");
        let (look, strangers): (Vec<_>, Vec<_>) = self
            .refused
            .iter()
            .partition(|((ip, _), s)| self.people.contains_key(ip) || s.what.keys().any(|(why, _)| known(why)));

        let _ = writeln!(o, "\nLOOK AT THESE before enforcing: {}", look.len());
        o.push_str("(someone signs in from that address, or the app sent a token the gate does not know)\n");
        for ((ip, app), s) in busiest(&look) {
            let who = self.people.get(ip).map_or("nobody signed in".into(), |p| {
                p.iter().cloned().collect::<Vec<_>>().join(", ")
            });
            let _ = writeln!(
                o,
                "\n  {ip} ({who})\n  {app}: {} times, {} to {}",
                s.times,
                or_unknown(&s.first),
                or_unknown(&s.last)
            );
            let mut what: Vec<_> = s.what.iter().collect();
            what.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
            for ((why, route), n) in what.iter().take(5) {
                let _ = writeln!(o, "    {n:>6}  {why}: {route}");
            }
            more(&mut o, "    ", what.len(), 5, "other requests");
        }
        more(&mut o, "\n  ", look.len(), ROWS, "apps like these");

        let _ = writeln!(
            o,
            "\nPassword sign-ins that will need a one-time code or porter: {}",
            self.passwords.values().sum::<u32>()
        );
        for (who, n) in &self.passwords {
            let _ = writeln!(o, "  {who}: {n}");
        }

        let _ = writeln!(
            o,
            "\nSTRANGERS (no token, nobody signs in from there): {} apps, {} requests",
            strangers.len(),
            strangers.iter().map(|(_, s)| s.times).sum::<u32>()
        );
        for ((ip, app), s) in busiest(&strangers) {
            let _ = writeln!(o, "  {:>6}  {ip}  {app}", s.times);
        }
        more(&mut o, "  ", strangers.len(), ROWS, "more");

        o.push_str(
            "\nWhat the reasons mean\n  \
             no token: the app sent none, and no app signed in at that address lately.\n  \
             media without a token: a picture or stream asked for by its address alone.\n  \
             no token, at home: a device there whose sign-in the gate does not know yet, or a script.\n  \
             Jellyfin could not be asked: it was down or slow; the app got an error, not a sign-out.\n  \
             unknown token: Jellyfin has ended it too, or it is an API key used from outside.\n  \
             administration from outside: works at home and over VPN only.\n  \
             not a route / too many tokens: attacks, or something to report.\n",
        );
        o
    }
}

fn or_unknown(s: &str) -> &str {
    if s.is_empty() { "?" } else { s }
}

type Row<'a> = (&'a (IpAddr, String), &'a Seen);

fn busiest<'a>(rows: &[Row<'a>]) -> Vec<Row<'a>> {
    let mut v = rows.to_vec();
    v.sort_by_key(|(_, s)| std::cmp::Reverse(s.times));
    v.truncate(ROWS);
    v
}

fn more(o: &mut String, indent: &str, all: usize, shown: usize, what: &str) {
    if all > shown {
        let _ = writeln!(o, "{indent}… and {} {what}", all - shown);
    }
}

pub fn run(input: impl BufRead) -> std::io::Result<String> {
    let mut r = Report::default();
    for line in input.split(b'\n') {
        // As bytes: one odd line must not end the report.
        r.add(&String::from_utf8_lossy(&line?));
    }
    Ok(r.text())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";

    fn report(lines: &[&str]) -> String {
        let text: Vec<_> = lines
            .iter()
            .map(|l| format!("2026-12-22T10:00:00+01:00 host gate[1]:  INFO gate: {l}"))
            .collect();
        run(text.join("\n").as_bytes()).unwrap()
    }

    #[test]
    fn people_and_strangers_are_told_apart() {
        let r = report(&[
            r#"signed in (password) ip=203.0.113.7 user="bob" client="Finamp" device="Phone""#,
            r#"refused: no token ip=203.0.113.7 enforce=false method="GET" path="/Items/42abc4242/Images/Primary" agent="Dart/3" client="" device="""#,
            r#"refused: no token ip=198.51.100.9 enforce=false method="GET" path="/.env" agent="curl""#,
            r#"refused: unknown token ip=198.51.100.8 enforce=false method="GET" path="/Items" agent="x" client="TV" device="Living \"room\" ip=1.1.1.1""#,
            r#"would refuse this password sign-in ip=203.0.113.7 user="bob""#,
            r#"refused: no token, at home ip=192.168.1.9 enforce=false method="GET" path="/Items/1/Images/Primary" agent="TV""#,
        ]);
        let (look, rest) = r.split_once("STRANGERS").unwrap();
        assert!(look.contains("203.0.113.7 (bob)"), "{r}");
        assert!(look.contains("GET /Items/{id}/Images/Primary"), "{r}");
        assert!(look.contains("198.51.100.8 (nobody signed in)"), "{r}");
        assert!(look.contains("bob: 1"), "{r}");
        assert!(look.contains("192.168.1.9 (nobody signed in)"), "{r}");
        assert!(!look.contains("198.51.100.9") && rest.contains("198.51.100.9"), "{r}");
        assert!(
            r.starts_with("Jellyfin gate, 2026-12-22 to 2026-12-22: 4 requests"),
            "{r}"
        );
        // A device name cannot pose as an address.
        assert!(!r.contains("1.1.1.1 ("), "{r}");
    }

    #[test]
    fn no_token_gets_out() {
        let r = report(&[
            &format!(
                r#"refused: unknown token ip=203.0.113.7 enforce=false method="GET" path="/Videos/9%3Fapi_key={TOKEN}/{TOKEN}" agent="a {TOKEN}" client="x{TOKEN}" device="y={TOKEN};""#
            ),
            &format!(
                r#"refused: no token ip=203.0.113.8 enforce=false method="GET" path="/{TOKEN}" agent="b/{TOKEN}""#
            ),
            &format!(r#"would refuse this password sign-in ip=203.0.113.7 user="{TOKEN}""#),
        ]);
        assert!(!r.contains(&TOKEN[..12]), "{r}");
        assert!(r.contains("2 requests"), "{r}");
    }

    #[test]
    fn other_lines_and_no_lines_are_fine() {
        assert!(report(&["listening", "refused: cut off ip=203.0.113.7 path=\"/unfin"]).contains(": 0 requests"));
        assert!(run(&b"\xff\xfe\n"[..]).unwrap().contains(": 0 requests"));
    }
}
