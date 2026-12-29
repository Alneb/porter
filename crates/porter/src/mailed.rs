// SPDX-License-Identifier: AGPL-3.0-or-later
//! Whoever has only a password gives a code from their mailbox too, before they change their email or set up a first
//! second factor from away (docs/SECURITY.md, 4).

use anyhow::Result;
use axum::extract::{Form, Query};
use axum::response::Response;
use signin::{mailed, tries};
use store::{Kind, Transaction};
use web::encode;
use web::me as pages;
use web::sign::{Sorry, sorry};

use crate::answer::{Answered, to};
use crate::letters;
use crate::me::{Me, SEND, prove_first, then};
use crate::visitor::{Asked, Sent};

impl Me {
    /// Is there an address of theirs that has answered, and can porter write to it?
    pub async fn has_mailbox(&self) -> Result<bool> {
        if self.v.app.cfg.mail.is_none() {
            return Ok(false);
        }
        let who = self.s.person.clone();
        let all = self.v.app.store.change(move |t| people::backup::mailboxes(t, &who));
        Ok(!all.await?.is_empty())
    }

    /// What they are shown in place of `page`, if it needs more than they have proved.
    pub async fn more_for(&self, page: &str) -> Result<Option<Response>> {
        if self.may_add().await? {
            return Ok(None);
        }
        Ok(Some(if self.has_mailbox().await? {
            to(&format!("/mailed?rd={}", encode(page)))
        } else {
            self.not_here()
        }))
    }

    /// The same for an address. Who has none that answered may give one with their password: there is nowhere to ask.
    /// Where porter sends no mail a new one could never answer, so there the password is not enough either.
    pub async fn more_for_email(&self, page: &str) -> Result<Option<Response>> {
        if self.v.app.cfg.mail.is_none() || self.has_mailbox().await? {
            self.more_for(page).await
        } else {
            Ok(None)
        }
    }
}

/// Where the code leads: as a fresh proof does, or back to codes for an app that waits (`/codes?rd=…`, as `about` writes
/// it). Always a page of ours, whatever the address says.
fn back(rd: &str) -> &str {
    let encoded = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~/%".contains(&b));
    match rd.strip_prefix(FOR_AN_APP) {
        Some(app) if encoded(app) => rd,
        _ => then(rd),
    }
}

pub const FOR_AN_APP: &str = "/codes?rd=";

pub async fn page(m: Me, Query(q): Query<Asked>) -> Answered {
    if !m.has_mailbox().await? {
        return Ok(to("/me"));
    }
    let m = m.at(format!("/mailed?rd={}", encode(back(&q.rd))));
    m.v.ok(pages::mailed(&m.v.look, back(&q.rd), false, None))
}

/// Without a code: send one. With one: is it right?
pub async fn give(m: Me, Form(f): Form<Sent>) -> Answered {
    let rd = back(&f.rd);
    let again = |sent: bool, s: Option<Sorry>| {
        let say = s.map(|s| sorry(&m.v.look, s));
        Ok(m.v.show(say.is_some(), pages::mailed(&m.v.look, rd, sent, say)))
    };
    if !m.v.good(&f) {
        return again(false, Some(Sorry::Stale));
    }
    // The mailbox comes on top of the password, not in its place.
    if !m.fresh(SEND) {
        // That page knows how to ask for the password and not to lose the app.
        return Ok(if rd.starts_with(FOR_AN_APP) {
            to(rd)
        } else {
            prove_first(rd)
        });
    }
    if !m.has_mailbox().await? {
        return Ok(to("/me"));
    }
    let (act, send, code) = (m.v.act(), f.code.trim().is_empty(), f.code.clone());
    let work = move |t: &Transaction| {
        act.still(t)?;
        // Apart from the codes of an app: a right one here must not give more tries at those.
        let guesses = format!("mailed {}", act.who);
        let counted = if send {
            format!("mail {}", act.who)
        } else {
            guesses.clone()
        };
        if !tries::take_short(t, &counted, act.now)? {
            return Ok(Err(Sorry::TooMany));
        }
        if !send {
            if !mailed::give(t, &act.session, &code, act.now)? {
                return Ok(Err(Sorry::Code));
            }
            tries::clear_short(t, &guesses)?;
            act.note(t, Kind::Ways, "gave a code from their mail")?;
            return Ok(Ok(()));
        }
        let code = mailed::make(t, &act.session, act.now)?;
        let name = people::get(t, &act.who)?.map(|p| p.name).unwrap_or_default();
        for to in people::backup::mailboxes(t, &act.who)? {
            let l = letters::code(act.lang, &name, &code, &act.place, act.app.site());
            act.mail(t, &to, l)?;
        }
        act.note(t, Kind::Ways, "asked for a code by mail")?;
        Ok(Ok(()))
    };
    match m.v.app.store.change(work).await? {
        Ok(()) if send => again(true, None),
        Ok(()) => Ok(to(rd)),
        Err(s) => again(!send, Some(s)),
    }
}

#[cfg(test)]
mod tests {
    use super::back;

    #[test]
    fn only_to_our_own_pages() {
        for ok in ["/email", "/codes", "/codes?rd=https%3A//photos.example.org/"] {
            assert_eq!(back(ok), ok);
        }
        for no in [
            "",
            "https://evil.example.net/",
            "//evil.example.net",
            "/codes?rd=a&b=c",
            "/codes?rd=a\r\nx: y",
        ] {
            assert_eq!(back(no), "/password", "{no}");
        }
    }
}
