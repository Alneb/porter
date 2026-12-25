// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mails: written into the database with the change they tell of, sealed because they may hold a
//! link, and sent in the background. So none is lost, and nobody learns from how long a page took.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use lettre::message::{Mailbox, MultiPart, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use store::{OptionalExtension, Seal, Transaction, params};

use crate::app::{App, now};
use crate::config::Mail;
use crate::letters::Letter;

#[derive(Serialize, Deserialize)]
pub struct Sealed {
    pub to: String,
    pub subject: String,
    pub text: String,
    /// Not in those that waited while porter was updated.
    #[serde(default)]
    pub html: String,
}

const PLACE: &str = "mail:body";
/// A day of trying, further and further apart.
const TRIES: i64 = 10;

pub fn queue(t: &Transaction, seal: &Seal, to: &str, l: Letter, now: i64) -> Result<()> {
    let l = Sealed {
        to: to.into(),
        subject: l.subject,
        text: l.text,
        html: l.html,
    };
    let body = seal.close(&serde_json::to_vec(&l)?, PLACE)?;
    t.execute("INSERT INTO mail (body, next) VALUES (?1, ?2)", params![body, now])?;
    Ok(())
}

struct Due {
    id: i64,
    body: Vec<u8>,
    tries: i64,
}

/// The next one that is due; its next try is set before this one, so a crash never sends it in a loop.
fn take(t: &Transaction, now: i64) -> Result<Option<Due>> {
    let q = "UPDATE mail SET tries = tries + 1, next = ?1 + (60 << min(tries, 9))
             WHERE id = (SELECT id FROM mail WHERE next <= ?1 ORDER BY next LIMIT 1) RETURNING id, body, tries";
    let due = t.query_row(q, [now], |r| {
        Ok(Due {
            id: r.get(0)?,
            body: r.get(1)?,
            tries: r.get(2)?,
        })
    });
    Ok(due.optional()?)
}

fn done(t: &Transaction, id: i64) -> Result<()> {
    t.execute("DELETE FROM mail WHERE id = ?1", [id])?;
    Ok(())
}

type Smtp = AsyncSmtpTransport<Tokio1Executor>;

pub fn smtp(c: &Mail) -> Result<(Smtp, Mailbox)> {
    let password = std::fs::read_to_string(&c.password_file);
    let password = password.context("reading the mail password")?;
    let s = Smtp::relay(&c.host)?.port(c.port);
    let s = s.credentials(Credentials::new(c.user.clone(), password.trim().into()));
    let s = s.timeout(Some(Duration::from_secs(30))).build();
    Ok((s, c.from.parse().context("mail.from")?))
}

fn message(from: &Mailbox, l: Sealed) -> Result<Message> {
    let m = Message::builder()
        .from(from.clone())
        .to(l.to.parse()?)
        .subject(l.subject);
    Ok(if l.html.is_empty() {
        m.header(ContentType::TEXT_PLAIN).body(l.text)?
    } else {
        m.multipart(MultiPart::alternative_plain_html(l.text, l.html))?
    })
}

async fn send(s: &(Smtp, Mailbox), l: Sealed) -> Result<()> {
    s.0.send(message(&s.1, l)?).await?;
    Ok(())
}

pub async fn run(app: Arc<App>) -> Result<()> {
    let Some(c) = &app.cfg.mail else { return Ok(()) };
    let mut smtp = smtp(c)?;
    // Beside the bare address a mailbox shows no name at all.
    smtp.1.name.get_or_insert_with(|| app.cfg.domain.clone());
    loop {
        match next(&app, &smtp).await {
            Ok(true) => continue,
            Ok(false) => {}
            // A full disk, say: it may be over in a moment.
            Err(e) => tracing::error!("the mail queue: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// `false`: nothing was due.
async fn next(app: &App, smtp: &(Smtp, Mailbox)) -> Result<bool> {
    let at = now();
    let Some(due) = app.store.change(move |t| take(t, at)).await? else {
        return Ok(false);
    };
    let sent = match app
        .seal
        .open(&due.body, PLACE)
        .and_then(|b| Ok(serde_json::from_slice(&b)?))
    {
        Ok(l) => send(smtp, l).await,
        Err(e) => Err(e),
    };
    let finished = sent.is_ok() || due.tries >= TRIES;
    if let Err(e) = sent {
        // Never to whom.
        tracing::error!("mail {} not sent, try {} of {TRIES}: {e:#}", due.id, due.tries);
    }
    if finished {
        app.store.change(move |t| done(t, due.id)).await?;
    }
    Ok(true)
}

#[cfg(test)]
pub fn all(t: &Transaction, seal: &Seal) -> Result<Vec<Sealed>> {
    let mut q = t.prepare("SELECT body FROM mail ORDER BY id")?;
    let all = q
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    all.iter()
        .map(|b| Ok(serde_json::from_slice(&seal.open(b, PLACE)?)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_goes_with_its_text_and_an_old_one_goes_alone() {
        let from = "example.org <noreply@example.org>".parse().unwrap();
        let of = |body: &str| {
            let l = serde_json::from_str(body).unwrap();
            String::from_utf8(message(&from, l).unwrap().formatted()).unwrap()
        };
        let old = of(r#"{"to": "ana@example.org", "subject": "s", "text": "words"}"#);
        assert!(old.contains("text/plain") && !old.contains("text/html"), "{old}");
        let new = of(r#"{"to": "ana@example.org", "subject": "s", "text": "words", "html": "<p>words</p>"}"#);
        let (plain, page) = (new.find("text/plain").unwrap(), new.find("text/html").unwrap());
        assert!(
            plain < page && new.contains("multipart/alternative"),
            "the last is the one that is shown"
        );
    }

    #[tokio::test]
    async fn waits_longer_each_time_and_is_sealed() {
        let s = store::Store::memory().unwrap();
        s.change(|t| {
            let seal = Seal::new(&[1; 32])?;
            let l = Letter {
                subject: "s".into(),
                text: "the link".into(),
                html: String::new(),
            };
            queue(t, &seal, "ana@example.org", l, 100)?;
            let raw: Vec<u8> = t.query_row("SELECT body FROM mail", [], |r| r.get(0))?;
            assert!(!raw.windows(8).any(|w| w == b"the link"));
            assert!(take(t, 99)?.is_none());
            assert_eq!(take(t, 100)?.unwrap().tries, 1);
            assert!(take(t, 159)?.is_none());
            let again = take(t, 160)?.unwrap();
            assert!(again.tries == 2 && take(t, 279)?.is_none());
            done(t, again.id)?;
            assert!(take(t, 9999)?.is_none());
            Ok(())
        })
        .await
        .unwrap();
    }
}
