// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tells the owner when the gate keeps out somebody who probably belongs here, before they have to complain.
//! Strangers are the log's business (`report`): a phone that rings for every scanner is soon ignored.

use std::net::IpAddr;

use crate::brake::Brake;
use crate::creds::Device;
use crate::notify::Notifier;
use crate::state::Whose;

/// The same trouble is told once a day…
const AGAIN: i64 = 24 * 3600;
/// …and never more than this in an hour, whatever happens.
const AN_HOUR: u32 = 6;

pub struct Alerts {
    to: Option<Notifier>,
    told: Brake<String>,
    hour: Brake<()>,
}

impl Alerts {
    pub fn new(to: Option<Notifier>) -> Self {
        Alerts {
            to,
            told: Brake::new(1, AGAIN),
            hour: Brake::new(AN_HOUR, 3600),
        }
    }

    /// Something only the owner can put right. The caller says it once.
    pub fn trouble(&self, what: &str) {
        if let Some(to) = &self.to {
            to.send("Jellyfin needs you", what);
        }
    }

    /// A request or a sign-in was really refused (not only watched).
    pub fn refused(&self, whose: &Whose, d: &Device, ip: IpAddr, why: &str, now: i64) {
        if let Some((title, body)) = self.words(whose, d, ip, why, now)
            && let Some(to) = &self.to
        {
            to.send(&title, &body);
        }
    }

    fn words(&self, whose: &Whose, d: &Device, ip: IpAddr, why: &str, now: i64) -> Option<(String, String)> {
        // What the refused one says of itself never makes a new key: it could be new every time.
        let one = match whose {
            Whose::Device(u) => format!("{u} {}", d.id),
            Whose::Home(u) => u.clone(),
        };
        // The day is only spent on what is really told.
        if !self.hour.take((), now) {
            return None;
        }
        if !self.told.take(format!("{one} {why}"), now) {
            self.hour.give_back(&());
            return None;
        }
        let device = match (plain(&d.device), plain(&d.client)) {
            (d, c) if d.is_empty() && c.is_empty() => "An unnamed app".to_string(),
            (d, c) if d.is_empty() || d == c => c,
            (d, c) if c.is_empty() => d,
            (d, c) => format!("{d} ({c})"),
        };
        let what = match why {
            "unknown token" | "no token" | "media without a token" | "no token, at home" => {
                "is not signed in any more. Signing in again on it fixes that."
            }
            "administration from outside" => "tried to change Jellyfin's settings, which only works from home.",
            "too many wrong passwords, wait 15 minutes" => {
                "typed too many wrong passwords. It can try again in 15 minutes."
            }
            "disabled in Jellyfin" => "tried an account that is disabled in Jellyfin.",
            "this account needs a one-time code here" => {
                "used a password, but this account needs a one-time code there."
            }
            "an administrator, from outside, with only a password" => {
                "used an administrator's password away from home. Quick Connect or a one-time code works."
            }
            "not a route this gate lets through" => {
                "asked for something that is never let through. If Jellyfin works there, there is nothing to do."
            }
            other => &format!("was refused: {other}."),
        };
        Some(match whose {
            Whose::Device(u) => (
                format!("{}: Jellyfin is not working on a device", plain(u)),
                format!("{device} {what} Address: {ip}."),
            ),
            Whose::Home(u) => (
                format!("Jellyfin kept out a device at {}'s address", plain(u)),
                format!(
                    "{device} {what} It is not one of {}'s known devices, only on the same network. \
                     If nobody there is trying to watch, there is nothing to do. Address: {ip}.",
                    plain(u)
                ),
            ),
        })
    }
}

/// The client's own words in a message: short, one line, and nothing a phone could take for a link.
fn plain(s: &str) -> String {
    let word = |c: char| c.is_alphanumeric() || c == '-';
    let s: String = s.chars().take(40).map(|c| if word(c) { c } else { ' ' }).collect();
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));

    fn tv(id: &str) -> Device {
        Device {
            client: "Android TV".into(),
            device: "Living room".into(),
            id: id.into(),
            ..Default::default()
        }
    }

    #[test]
    fn it_tells_who_and_why_once_a_day() {
        let a = Alerts::new(None);
        let bob = Whose::Device("bob".into());
        let (title, body) = a.words(&bob, &tv("1"), IP, "unknown token", 0).unwrap();
        assert_eq!(title, "bob: Jellyfin is not working on a device");
        assert!(
            body.contains("Living room (Android TV) is not signed in any more"),
            "{body}"
        );
        assert!(a.words(&bob, &tv("1"), IP, "unknown token", AGAIN - 1).is_none());
        assert!(a.words(&bob, &tv("1"), IP, "unknown token", AGAIN).is_some());
    }

    #[test]
    fn a_flood_rings_a_few_times_and_hides_nobody() {
        let a = Alerts::new(None);
        let tell = |user: &str, id: &str, now| {
            a.words(&Whose::Home(user.into()), &tv(id), IP, "unknown token", now)
                .is_some()
        };
        // Another device id each time is still the same home.
        assert_eq!((0..100).filter(|n| tell("bob", &n.to_string(), 0)).count(), 1);
        let rang = (0..100).filter(|n| tell(&format!("u{n}"), "1", 0)).count();
        assert_eq!(rang, AN_HOUR as usize - 1);
        // Whoever came when the hour was full is told of later.
        assert!(!tell("ana", "1", 1));
        assert!(tell("ana", "1", 3600));
    }

    #[test]
    fn a_device_cannot_write_links_or_lines() {
        let a = Alerts::new(None);
        let d = Device {
            device: "x\nhttps://evil.example/x [tap](y)".into(),
            id: "z".into(),
            ..Default::default()
        };
        let (_, body) = a.words(&Whose::Home("bob".into()), &d, IP, "no token", 0).unwrap();
        assert!(
            !body.contains('\n') && !body.contains("evil.example") && !body.contains('/') && !body.contains('['),
            "{body}"
        );
    }
}
