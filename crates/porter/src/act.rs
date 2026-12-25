// SPDX-License-Identifier: AGPL-3.0-or-later
//! Somebody changes something: what the log and the mails say about it.

use anyhow::Result;
use people::By;
use signin::link::{self, Purpose};
use store::{DAY, Kind, Transaction, note};
use web::Lang;

use crate::app::{App, Shared};
use crate::letters::{self, Event, Letter};
use crate::mail;
use crate::visitor::Visit;

#[derive(Clone)]
pub struct Act {
    pub app: Shared,
    /// Empty: nobody who is signed in.
    pub who: String,
    /// The session it is done with; empty: none.
    pub session: String,
    pub place: String,
    pub now: i64,
    pub lang: Lang,
}

impl Visit {
    pub fn act(&self) -> Act {
        Act {
            app: self.app.clone(),
            who: self.session.as_ref().map(|s| s.person.clone()).unwrap_or_default(),
            session: self.session.as_ref().map(|s| s.id.clone()).unwrap_or_default(),
            place: self.place(),
            now: self.now,
            lang: self.look.lang,
        }
    }
}

/// The session ended while its change was on the way (15).
#[derive(Debug)]
pub struct Ended;

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the session ended meanwhile")
    }
}

impl std::error::Error for Ended {}

impl Act {
    /// First in every change somebody makes with their session: a form takes a while to arrive and its password
    /// to be hashed, and by then somebody may have signed them out everywhere.
    pub fn still(&self, t: &Transaction) -> Result<()> {
        let q = "SELECT count(*) FROM sessions WHERE id = ?1 AND person = ?2";
        let n: i64 = t.query_row(q, [&self.session, &self.who], |r| r.get(0))?;
        if n == 1 { Ok(()) } else { Err(Ended.into()) }
    }

    pub fn by(&self) -> By<'_> {
        By {
            id: &self.who,
            place: &self.place,
        }
    }

    pub fn note(&self, t: &Transaction, kind: Kind, what: &str) -> Result<()> {
        note(t, self.now, &self.who, kind, what, &self.place)
    }

    /// Tells `person`, at every confirmed address, in the language of whoever did it.
    pub fn warn(&self, t: &Transaction, person: &str, e: Event<'_>) -> Result<()> {
        let Some(p) = people::get(t, person)? else {
            return Ok(());
        };
        for to in people::backup::mailboxes(t, person)? {
            let l = letters::warning(e, self.lang, &p.name, &self.place, &self.app.cfg.origin);
            self.mail(t, &to, l)?;
        }
        Ok(())
    }

    /// Nothing happens where porter sends no mail.
    pub fn mail(&self, t: &Transaction, to: &str, l: Letter) -> Result<()> {
        if self.app.cfg.mail.is_none() {
            return Ok(());
        }
        mail::queue(t, &self.app.seal, to, l, self.now)
    }

    /// A new link for `person`, the same to every address in `to`. `data`: what it is to confirm.
    pub fn mail_link(&self, t: &Transaction, p: Purpose, person: &str, data: &str, to: &[String]) -> Result<()> {
        let link = new_link(t, &self.app, p, person, data, self.now)?;
        // Whoever reads it may have more than one account, or none here: the one that asks has a name.
        let who = people::get(t, person)?.map(|p| p.name).unwrap_or_default();
        for to in to {
            let l = match p {
                Purpose::ConfirmEmail | Purpose::ConfirmBackup => {
                    letters::confirm(p, self.lang, &who, &self.app.cfg.origin, &link)
                }
                _ => letters::with_link(p, self.lang, &link),
            };
            self.mail(t, to, l)?;
        }
        Ok(())
    }

    pub fn mail_address(&self, t: &Transaction, p: Purpose, link: &str, to: &[String]) -> Result<()> {
        for to in to {
            self.mail(t, to, letters::with_link(p, self.lang, link))?;
        }
        Ok(())
    }
}

/// Where a link leads.
pub fn address(a: &App, p: Purpose, code: &str) -> String {
    let page = match p {
        Purpose::Invite => "join",
        Purpose::ConfirmEmail => "confirm",
        Purpose::ConfirmBackup => "confirm-backup",
        Purpose::NewPassword => "reset",
        Purpose::Recover => "recover",
    };
    format!("{}/{page}?code={code}", a.cfg.origin)
}

/// For a person. The owner may pass one on by hand, so an hour would often be too short.
pub fn new_link(t: &Transaction, a: &App, p: Purpose, person: &str, data: &str, now: i64) -> Result<String> {
    let days = match p {
        Purpose::ConfirmEmail | Purpose::ConfirmBackup => 7,
        _ => 1,
    };
    let code = link::make(t, p, person, data, now + days * DAY)?;
    Ok(address(a, p, code.expose()))
}
