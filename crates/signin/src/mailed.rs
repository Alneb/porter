// SPDX-License-Identifier: AGPL-3.0-or-later
//! A code mailed to somebody who has only a password, before they change what gets an account back. It is good in the
//! session that asked for it, once, for a quarter of an hour. Tries are counted by the caller (`tries::take_short`).

use anyhow::Result;
use store::{OptionalExtension, Transaction, params};

/// How long a code works, and how long what it proved counts, in seconds.
pub const LASTS: i64 = 15 * 60;

fn hash(session: &str, code: &str) -> [u8; 32] {
    store::hash(&format!("{session} {code}"))
}

/// A new one, eight digits, in place of the one before.
pub fn make(t: &Transaction, session: &str, now: i64) -> Result<String> {
    let mut b = [0u8; 8];
    store::random(&mut b)?;
    let code = format!("{:08}", u64::from_le_bytes(b) % 100_000_000);
    t.execute(
        "INSERT INTO mailed (session, hash, until) VALUES (?1, ?2, ?3)
         ON CONFLICT (session) DO UPDATE SET hash = excluded.hash, until = excluded.until",
        params![session, hash(session, &code), now + LASTS],
    )?;
    Ok(code)
}

/// Was it right? As typed: with spaces, perhaps.
pub fn give(t: &Transaction, session: &str, typed: &str, now: i64) -> Result<bool> {
    let code: String = typed.chars().filter(|c| !c.is_whitespace()).collect();
    let q = "UPDATE mailed SET hash = NULL, given = ?3 WHERE session = ?1 AND hash = ?2 AND until > ?3";
    Ok(t.execute(q, params![session, hash(session, &code), now])? == 1)
}

pub fn given(t: &Transaction, session: &str, now: i64) -> Result<bool> {
    let q = "SELECT given FROM mailed WHERE session = ?1";
    let at: Option<Option<i64>> = t.query_row(q, [session], |r| r.get(0)).optional()?;
    Ok(at.flatten().is_some_and(|at| now - at < LASTS))
}
