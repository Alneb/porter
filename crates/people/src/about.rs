// SPDX-License-Identifier: AGPL-3.0-or-later
//! What people may say about themselves: Authelia's fields, all of them optional. An app gets them only
//! if it is registered for the scope they belong to.

use std::collections::BTreeMap;

use anyhow::Result;
use store::{Transaction, note, params};

use crate::{By, No};

pub type About = BTreeMap<String, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Lines,
    Link,
    Date,
    Zone,
    Language,
    Phone,
}

/// Name (as apps know it), what it may hold.
pub const FIELDS: [(&str, Kind); 14] = [
    ("name", Kind::Text),
    ("given_name", Kind::Text),
    ("middle_name", Kind::Text),
    ("family_name", Kind::Text),
    ("nickname", Kind::Text),
    ("gender", Kind::Text),
    ("birthdate", Kind::Date),
    ("phone_number", Kind::Phone),
    ("address", Kind::Lines),
    ("locale", Kind::Language),
    ("zoneinfo", Kind::Zone),
    ("website", Kind::Link),
    ("profile", Kind::Link),
    ("picture", Kind::Link),
];

pub fn good(kind: Kind, v: &str) -> bool {
    let only = |more: &[u8]| v.bytes().all(|b| b.is_ascii_alphanumeric() || more.contains(&b));
    let short = v.chars().count() <= 200;
    match kind {
        Kind::Text => short && !v.chars().any(char::is_control),
        Kind::Lines => v.chars().count() <= 500 && !v.chars().any(|c| c.is_control() && c != '\n'),
        // Never `javascript:`: apps show these as links.
        Kind::Link => {
            short
                && v.starts_with("https://")
                && !v.contains(|c: char| c.is_whitespace() || c.is_control() || "\"<>".contains(c))
        }
        Kind::Date => {
            let p: Vec<&str> = v.split('-').collect();
            let number = |i: usize, len: usize, most: u32| {
                p.get(i)
                    .is_some_and(|x| x.len() == len && x.parse().is_ok_and(|n: u32| (1..=most).contains(&n)))
            };
            p.len() == 3 && only(b"-") && number(0, 4, 9999) && number(1, 2, 12) && number(2, 2, 31)
        }
        Kind::Zone => short && only(b"/_+-") && v.contains('/') || v == "UTC",
        Kind::Language => (2..=35).contains(&v.len()) && only(b"-"),
        Kind::Phone => {
            v.len() <= 32
                && v.starts_with('+')
                && v[1..].bytes().all(|b| b.is_ascii_digit() || b" -".contains(&b))
                && v.bytes().filter(u8::is_ascii_digit).count() >= 5
        }
    }
}

pub fn of(t: &Transaction, person: &str) -> Result<About> {
    let mut q = t.prepare_cached("SELECT field, value FROM about WHERE person = ?1")?;
    let all = q.query_map([person], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(all.collect::<Result<_, _>>()?)
}

/// All of them at once. `Err(No::BadField)`, and nothing is changed, if one is not right.
pub fn set(t: &Transaction, by: By, person: &str, new: &About, now: i64) -> Result<()> {
    for (field, kind) in FIELDS {
        let v = new.get(field).map_or("", |v| v.trim());
        if !v.is_empty() && !good(kind, v) {
            return Err(No::BadField.into());
        }
        t.execute("DELETE FROM about WHERE person = ?1 AND field = ?2", [person, field])?;
        if !v.is_empty() {
            t.execute(
                "INSERT INTO about (person, field, value) VALUES (?1, ?2, ?3)",
                params![person, field, v],
            )?;
        }
    }
    note(
        t,
        now,
        by.id,
        store::Kind::People,
        &format!("changed what is said about {person}"),
        by.place,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_each_may_hold() {
        for (k, yes, no) in [
            (Kind::Text, "José Ñ. O'Neil", "a\nb"),
            (Kind::Lines, "Calle 1\nMadrid", "a\rb"),
            (Kind::Link, "https://ana.example.org/me", "javascript:alert(1)"),
            (Kind::Link, "https://a.org", "https://a.org/\" onload="),
            (Kind::Date, "1990-02-28", "1990-13-01"),
            (Kind::Date, "2001-12-31", "01-12-2001"),
            (Kind::Zone, "Europe/Madrid", "Europe Madrid"),
            (Kind::Zone, "UTC", "Madrid"),
            (Kind::Language, "es-ES", "es_ES;q=1"),
            (Kind::Phone, "+34 600 000 000", "600000000"),
            (Kind::Phone, "+1-555-0100", "+1<script>"),
        ] {
            assert!(good(k, yes) && !good(k, no), "{k:?} {yes} {no}");
        }
    }
}
