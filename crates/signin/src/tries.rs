// SPDX-License-Identifier: AGPL-3.0-or-later
//! Limits on guessing (7). Counted before a password is looked at, per address block and per account.
//!
//! A browser that has signed in to an account before has a count of its own for it: strangers who guess
//! at the account, or from the same address, slow each other down and not its owner.

use std::net::IpAddr;

use anyhow::Result;
use store::{DAY, Transaction, params};

const WINDOW: i64 = 15 * 60;
/// One home; then a whole provider's block, which is what an IPv6 guesser can have.
const PER_HOME: i64 = 20;
const PER_BLOCK: i64 = 100;
const PER_ACCOUNT: i64 = 30;
const PER_SHORT: i64 = 10;
/// Ten in every quarter of an hour, day after day, would find a code within months.
const PER_SHORT_DAY: i64 = 50;
/// The address blocks a visitor belongs to, smallest first.
fn blocks(ip: IpAddr) -> [String; 2] {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let [x, y, z, _] = a.octets();
            [format!("ip {a}"), format!("ip {x}.{y}.{z}.0/24")]
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            let home = format!("ip {:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3]);
            [home, format!("ip {:x}:{:x}:{:x}::/48", s[0], s[1], s[2])]
        }
    }
}

/// `account`: the name as typed, lower case, whether or not it exists: a limit that only real names
/// have would tell which are real. `known`: this browser has signed in to it before.
/// `false`: too many, do not even look at the password.
pub fn take(t: &Transaction, ip: IpAddr, account: &str, known: bool, now: i64) -> Result<bool> {
    if known {
        return count(t, &format!("known {}", of(account)), PER_ACCOUNT, WINDOW, now);
    }
    let here = take_here(t, ip, now)?;
    Ok(count(t, &of(account), PER_ACCOUNT, WINDOW, now)? && here)
}

/// What is not about one account, such as links.
pub fn take_here(t: &Transaction, ip: IpAddr, now: i64) -> Result<bool> {
    let [home, block] = blocks(ip);
    let home = count(t, &home, PER_HOME, WINDOW, now)?;
    Ok(count(t, &block, PER_BLOCK, WINDOW, now)? && home)
}

/// Codes and PINs are short, so these have a limit of their own, for a known browser too (8).
/// Whoever gets here has given the password already.
pub fn take_short(t: &Transaction, person: &str, now: i64) -> Result<bool> {
    let day = count(t, &format!("day {person}"), PER_SHORT_DAY, DAY, now)?;
    Ok(count(t, &format!("short {person}"), PER_SHORT, WINDOW, now)? && day)
}

pub fn clear_short(t: &Transaction, person: &str) -> Result<()> {
    t.execute("DELETE FROM tries WHERE what = ?1", [format!("short {person}")])?;
    // Not the whole day: whoever guesses must not be helped by the owner's own sign-ins.
    uncount(t, &format!("day {person}"))
}

/// With a new password, whoever guessed codes behind the old one has to start again.
pub fn forget(t: &Transaction, person: &str) -> Result<()> {
    let both = [format!("short {person}"), format!("day {person}")];
    t.execute("DELETE FROM tries WHERE what IN (?1, ?2)", both)?;
    Ok(())
}

/// It was right: that try does not count. The others still do.
pub fn give_back(t: &Transaction, ip: IpAddr, account: &str, known: bool) -> Result<()> {
    if known {
        return uncount(t, &format!("known {}", of(account)));
    }
    let [home, block] = blocks(ip);
    [home, block, of(account)].iter().try_for_each(|what| uncount(t, what))
}

fn uncount(t: &Transaction, what: &str) -> Result<()> {
    t.execute("UPDATE tries SET count = max(count - 1, 0) WHERE what = ?1", [what])?;
    Ok(())
}

/// Hashed: people type their password in the name field.
fn of(account: &str) -> String {
    let h = store::hash(&account.trim().to_lowercase());
    format!("account {}", hex::encode(h))
}

fn count(t: &Transaction, what: &str, most: i64, window: i64, now: i64) -> Result<bool> {
    let n: i64 = t.query_row(
        "INSERT INTO tries (what, count, since) VALUES (?1, 1, ?2)
             ON CONFLICT (what) DO UPDATE SET
               count = CASE WHEN since + ?3 <= ?2 THEN 1 ELSE count + 1 END,
               since = CASE WHEN since + ?3 <= ?2 THEN ?2 ELSE since END
             RETURNING count",
        params![what, now, window],
        |r| r.get(0),
    )?;
    Ok(n <= most)
}

/// Now and then.
pub fn forget_old(t: &Transaction, now: i64) -> Result<()> {
    t.execute("DELETE FROM tries WHERE since + ?1 <= ?2", [DAY, now])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn a_home_a_block_and_an_account() {
        let s = store::Store::memory().unwrap();
        s.change(|t| {
            let a = ip("203.0.113.7");
            for _ in 0..PER_HOME {
                assert!(take(t, a, "ana", false, 0)?);
            }
            assert!(!take(t, a, "bob", false, 0)?, "one home, whoever it tries");
            for _ in 0..PER_ACCOUNT {
                assert!(take(t, a, "ana", true, 0)?, "a browser that was here before");
            }
            assert!(!take(t, a, "ana", true, 0)?, "but not for ever");
            assert!(take(t, a, "ana", false, WINDOW)?, "a quarter of an hour later");
            forget_old(t, 2 * DAY)?;
            let left: i64 = t.query_row("SELECT count(*) FROM tries", [], |r| r.get(0))?;
            assert_eq!(left, 0);

            // From everywhere at one account: strangers wait, its owner does not.
            for i in 0..PER_ACCOUNT {
                let from = ip(&format!("198.51.{i}.9"));
                assert!(take(t, from, "Ana ", false, 0)?);
            }
            assert!(!take(t, ip("192.0.2.1"), "ana", false, 0)?);
            assert!(take(t, ip("192.0.2.1"), "ana", true, 0)?);

            // Codes: right ones in between do not start the day again.
            let mut through = 0;
            for i in 0..90 {
                let ok = take_short(t, "p", i * WINDOW / 10)?;
                through += i64::from(ok);
                if i % 9 == 8 && ok {
                    clear_short(t, "p")?;
                }
            }
            assert!((PER_SHORT_DAY..PER_SHORT_DAY + 10).contains(&through), "{through}");

            // IPv6: moving to the next /64 helps only so long.
            let mut through = 0;
            for i in 0..200 {
                let from = ip(&format!("2001:db8:1:{i:x}::5"));
                through += i64::from(take(t, from, &format!("n{i}"), false, 0)?);
            }
            assert_eq!(through, PER_BLOCK);
            assert_eq!(blocks(ip("::ffff:203.0.113.7")), blocks(a));
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn being_right_costs_nothing() {
        let s = store::Store::memory().unwrap();
        s.change(|t| {
            let a = ip("203.0.113.7");
            for _ in 0..200 {
                assert!(take(t, a, "ana", false, 0)?);
                give_back(t, a, "ana", false)?;
            }
            Ok(())
        })
        .await
        .unwrap();
    }
}
