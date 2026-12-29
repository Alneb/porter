// SPDX-License-Identifier: AGPL-3.0-or-later
//! "About you", changing the email, and setting up codes from an app or a YubiKey.

use anyhow::{Result, anyhow};
use axum::extract::{Form, Query};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use people::about::{self, About, FIELDS};
use people::backup::{self, Backup};
use people::{No, Person};
use qrcode::{Color, QrCode};
use signin::link::Purpose;
use signin::{code, session, touch as key_types, tries};
use store::{Kind, Transaction, ring};
use web::about as pages;
use web::sign::{Sorry, sorry};

use crate::act::Act;
use crate::answer::{Answered, to, to_signin};
use crate::enter::has_app;
use crate::letters::Event;
use crate::mailed::FOR_AN_APP;
use crate::me::{Me, OPEN, SEND, prove_first};
use crate::owner::{Owner, Step, surely};
use crate::visitor::{Asked, Sent, Visit};

fn typed(f: &Sent) -> About {
    // One of the form's own names is a field too.
    let get = |k: &str| match k {
        "name" => f.name.clone(),
        k => f.rest.get(k).cloned().unwrap_or_default(),
    };
    FIELDS
        .iter()
        .map(|(k, _)| ((*k).to_string(), get(k).replace("\r\n", "\n")))
        .collect()
}

async fn person(v: &Visit, id: &str) -> Result<Option<Person>> {
    let id = id.to_string();
    v.app.store.change(move |t| people::get(t, &id)).await
}

async fn backups(v: &Visit, id: &str) -> Result<Vec<Backup>> {
    let id = id.to_string();
    v.app.store.change(move |t| backup::of(t, &id)).await
}

async fn show(v: &Visit, p: &Person, whose: bool, a: &About, say: Option<&str>, saved: bool) -> Answered {
    let others = backups(v, &p.id).await?;
    let others: Vec<_> = others.iter().map(|b| (&b.email[..], b.ok)).collect();
    let e = pages::Email {
        now: p.email.as_deref(),
        ok: p.email_ok,
        backups: &others,
        mail: v.app.cfg.mail.is_some(),
    };
    Ok(v.show(
        say.is_some(),
        pages::about(&v.look, whose.then_some((&p.id, &p.name)), a, &e, say, saved),
    ))
}

async fn stale(v: &Visit, p: &Person, whose: bool, f: &Sent) -> Answered {
    show(v, p, whose, &typed(f), Some(sorry(&v.look, Sorry::Stale)), false).await
}

async fn save(v: &Visit, p: &Person, whose: bool, new: About) -> Answered {
    let (act, id, about) = (v.act(), p.id.clone(), new.clone());
    let work = move |t: &Transaction| {
        act.still(t)?;
        about::set(t, act.by(), &id, &about, act.now)
    };
    let done = v.app.store.change(work).await;
    match done {
        Ok(()) => show(v, p, whose, &new, None, true).await,
        Err(e) if e.downcast_ref() == Some(&No::BadField) => {
            let say = v.look.lang.t(
                "One of these is not written as it should be. A link starts with https://, a phone with + and its country.",
                "Algo no está escrito como debe. Un enlace empieza por https://, un teléfono por + y su país.",
            );
            show(v, p, whose, &new, Some(say), false).await
        }
        Err(e) => Err(e.into()),
    }
}

pub async fn mine(m: Me) -> Answered {
    match person(&m.v, &m.s.person).await? {
        Some(p) => show(&m.v, &p, false, &p.about, None, false).await,
        None => Ok(to("/signin")),
    }
}

pub async fn mine_save(m: Me, Form(f): Form<Sent>) -> Answered {
    match person(&m.v, &m.s.person).await? {
        Some(p) if m.v.good(&f) => save(&m.v, &p, false, typed(&f)).await,
        Some(p) => stale(&m.v, &p, false, &f).await,
        None => Ok(to("/signin")),
    }
}

pub async fn theirs(Owner(v): Owner, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/people/about?id={}", web::encode(&q.id)));
    let Some(who) = person(&v, &q.id).await? else {
        return Ok(to("/people"));
    };
    show(&v, &who, true, &who.about, None, false).await
}

pub async fn theirs_save(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let v = v.at(format!("/people/about?id={}", web::encode(&f.id)));
    let Some(who) = person(&v, &f.id).await? else {
        return Ok(to("/people"));
    };
    if !v.good(&f) {
        return stale(&v, &who, true, &f).await;
    }
    save(&v, &who, true, typed(&f)).await
}

/// The old address stays, and is told, until the new one has answered.
fn change_email(act: &Act, t: &Transaction, who: &str, email: &str) -> Result<()> {
    if people::new_email(t, act.by(), who, email, act.now)? {
        act.warn(t, who, Event::NewEmail)?;
    }
    act.mail_link(t, Purpose::ConfirmEmail, who, email, &[email.into()])
}

async fn email_page(v: &Visit, who: &Person, whose: bool, typed: &str, say: Option<&str>, sent: bool) -> Answered {
    let whose = whose.then_some((&who.id[..], &who.name[..]));
    Ok(v.show(
        say.is_some(),
        pages::email(&v.look, whose, typed, v.app.cfg.mail.is_some(), say, sent),
    ))
}

/// Nobody else can hear of it: there was no mailbox to warn. The owner may know that it was not them.
fn tell_owner(act: &Act, t: &Transaction) -> Result<()> {
    let what = "gave a first email address with only a password, not at home";
    ring(t, act.now, &act.who, Kind::Ways, what, &act.place)
}

/// `bare`: with nothing but the password.
async fn email_send(v: &Visit, who: &Person, whose: bool, email: &str, bare: bool) -> Answered {
    let (act, id, email) = (v.act(), who.id.clone(), email.trim().to_string());
    let typed = email.clone();
    // Not a way to send mail to strangers without end.
    let work = move |t: &Transaction| {
        act.still(t)?;
        if !tries::take_short(t, &format!("mail {}", act.who), act.now)? {
            return Err(No::BadEmail.into());
        }
        // Without mail nothing can be confirmed, so a confirmed address would stay for ever.
        if act.app.cfg.mail.is_none() {
            t.execute("UPDATE people SET email_ok = 0 WHERE id = ?1", [&id])?;
        }
        change_email(&act, t, &id, &email)?;
        if bare { tell_owner(&act, t) } else { Ok(()) }
    };
    match v.app.store.change(work).await {
        Ok(()) => email_page(v, who, whose, "", None, true).await,
        Err(e) if e.downcast_ref::<No>().is_some() => {
            let say = v.look.lang.t(
                "That is not an email address, or you tried too often.",
                "Eso no es un correo, o lo has intentado demasiadas veces.",
            );
            email_page(v, who, whose, &typed, Some(say), false).await
        }
        Err(e) => Err(e.into()),
    }
}

pub async fn email(m: Me) -> Answered {
    if !m.fresh(OPEN) {
        return Ok(prove_first("/email"));
    }
    if let Some(r) = m.more_for_email("/email").await? {
        return Ok(r);
    }
    match person(&m.v, &m.s.person).await? {
        Some(p) => email_page(&m.v, &p, false, p.email.as_deref().unwrap_or_default(), None, false).await,
        None => Ok(to("/signin")),
    }
}

pub async fn email_save(m: Me, Form(f): Form<Sent>) -> Answered {
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(prove_first("/email"));
    }
    // The address can get a new password, and that a second factor: a stolen password must not reach it (4).
    if let Some(r) = m.more_for_email("/email").await? {
        return Ok(r);
    }
    let bare = !m.may_add().await?;
    match person(&m.v, &m.s.person).await? {
        Some(p) => email_send(&m.v, &p, false, &f.email, bare).await,
        None => Ok(to("/signin")),
    }
}

pub async fn their_email(Owner(v): Owner, Query(q): Query<Asked>) -> Answered {
    let v = v.at(format!("/people/email?id={}", web::encode(&q.id)));
    let Some(who) = person(&v, &q.id).await? else {
        return Ok(to("/people"));
    };
    let now = who.email.clone().unwrap_or_default();
    email_page(&v, &who, true, &now, None, false).await
}

/// The address can get a new password: an open browser must not be enough to put another there.
pub async fn their_email_save(Owner(v): Owner, Form(f): Form<Sent>) -> Answered {
    let step = Step("/people/email", "changing this email", "cambiar este correo");
    let back = format!("/people/one?id={}", web::encode(&f.id));
    surely(v, f, step, &back, their_email_change).await
}

async fn their_email_change(v: Visit, f: Sent) -> Answered {
    let v = v.at(format!("/people/email?id={}", web::encode(&f.id)));
    let Some(who) = person(&v, &f.id).await? else {
        return Ok(to("/people"));
    };
    let a = &v.app;
    // An owner's own address, only from their own page: that one asks for a proof.
    if !v.good(&f) || who.groups.owns(&a.cfg.owner_group) {
        return Ok(to("/people"));
    }
    email_send(&v, &who, true, &f.email, false).await
}

/// As for the main address: whoever holds one can get a new password (4).
pub async fn backup(m: Me) -> Answered {
    if !m.fresh(OPEN) {
        return Ok(prove_first("/email/backup"));
    }
    if m.v.app.cfg.mail.is_none() {
        return Ok(to("/about"));
    }
    if let Some(r) = m.more_for_email("/email/backup").await? {
        return Ok(r);
    }
    m.v.ok(pages::backup(&m.v.look, "", None, false))
}

/// The change itself, or why not.
async fn change_backup(
    m: &Me,
    f: &Sent,
    work: impl FnOnce(&Transaction, &Act, &str) -> Result<()> + Send + 'static,
) -> Result<Option<No>> {
    let (act, email) = (m.v.act(), f.email.trim().to_string());
    let done = m.v.app.store.change(move |t| {
        act.still(t)?;
        work(t, &act, &email)
    });
    match done.await {
        Ok(()) => Ok(None),
        Err(e) => e.downcast::<No>().map(Some),
    }
}

pub async fn backup_add(m: Me, Form(f): Form<Sent>) -> Answered {
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(prove_first("/email/backup"));
    }
    if m.v.app.cfg.mail.is_none() {
        return Ok(to("/about"));
    }
    if let Some(r) = m.more_for_email("/email/backup").await? {
        return Ok(r);
    }
    let bare = !m.may_add().await?;
    let work = move |t: &Transaction, act: &Act, email: &str| {
        if !tries::take_short(t, &format!("mail {}", act.who), act.now)? {
            return Err(No::BadEmail.into());
        }
        backup::add(t, act.by(), email, act.now)?;
        act.warn(t, &act.who, Event::NewBackup)?;
        act.mail_link(t, Purpose::ConfirmBackup, &act.who, email, &[email.into()])?;
        if bare { tell_owner(act, t) } else { Ok(()) }
    };
    let no = change_backup(&m, &f, work).await?;
    let say = m.v.look.lang.t(
        "That is not another email address, you have three already, or you tried too often.",
        "Eso no es otro correo, ya tienes tres o lo has intentado demasiadas veces.",
    );
    let (typed, say) = if no.is_some() {
        (&f.email[..], Some(say))
    } else {
        ("", None)
    };
    Ok(m.v.show(no.is_some(), pages::backup(&m.v.look, typed, say, no.is_none())))
}

pub async fn backup_remove(m: Me, Form(f): Form<Sent>) -> Answered {
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(prove_first("/about"));
    }
    if let Some(r) = m.more_for("/about").await? {
        return Ok(r);
    }
    let work = |t: &Transaction, act: &Act, email: &str| {
        // First, so that the one removed hears of it too.
        act.warn(t, &act.who, Event::BackupGone)?;
        backup::remove(t, act.by(), email, act.now)
    };
    change_backup(&m, &f, work).await?;
    Ok(to("/about"))
}

// ---- Codes ----

fn place(m: &Me) -> String {
    format!("codes:new:{}", m.s.id)
}

async fn codes_show(m: &Me, rd: &str, secret: &[u8], say: Option<&str>) -> Answered {
    let had = has_app(&m.v.app, &m.s.person).await?;
    let text = code::base32(secret);
    let app = &m.v.app;
    let host = app.cfg.origin.trim_start_matches("https://");
    let url = format!(
        "otpauth://totp/{host}:{}?secret={text}&issuer={host}&algorithm=SHA1&digits=6&period=30",
        m.s.name
    );
    let qr = QrCode::new(url).map_err(|e| anyhow!("QR: {e}"))?;
    let dark: Vec<bool> = qr.to_colors().into_iter().map(|c| c == Color::Dark).collect();
    let sealed = URL_SAFE_NO_PAD.encode(app.seal.close(secret, &place(m))?);
    Ok(m.v.show(
        say.is_some(),
        pages::codes(&m.v.look, rd, &text, &sealed, (qr.width(), &dark), had, say),
    ))
}

/// `rd`: an app's sign-in that asks for them, to go on with afterwards.
pub async fn codes(m: Me, Query(q): Query<Asked>) -> Answered {
    if !m.fresh(OPEN) {
        return Ok(codes_first(&q.rd));
    }
    let m = m.at(format!("/codes?rd={}", web::encode(&q.rd)));
    if let Some(r) = m.more_for(&codes_page(&q.rd)).await? {
        return Ok(r);
    }
    let mut secret = zeroize::Zeroizing::new([0u8; 20]);
    store::random(&mut secret[..])?;
    codes_show(&m, &q.rd, &secret[..], None).await
}

fn codes_page(rd: &str) -> String {
    if rd.is_empty() {
        "/codes".into()
    } else {
        format!("{FOR_AN_APP}{}", web::encode(rd))
    }
}

fn codes_first(rd: &str) -> Response {
    if rd.is_empty() {
        prove_first("/codes")
    } else {
        to_signin(rd)
    }
}

/// On only after a right code: a phone that did not take it would lock its person out.
pub async fn codes_on(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(codes_first(&f.rd));
    }
    if let Some(r) = m.more_for(&codes_page(&f.rd)).await? {
        return Ok(r);
    }
    let sealed = URL_SAFE_NO_PAD.decode(&f.prompt).unwrap_or_default();
    // Of this session only.
    let Ok(secret) = a.seal.open(&sealed, &place(&m)) else {
        return Ok(to("/codes"));
    };
    let keep = a.seal.close(&secret, &code::place(&m.s.person))?;
    let (act, main, plain) = (m.v.act(), m.main.clone(), secret.clone());
    let done = a.store.change(move |t: &Transaction| {
        act.still(t)?;
        let (person, now) = (&act.who, act.now);
        if !tries::take_short(t, person, now)? {
            return Ok(Err(Sorry::TooMany));
        }
        if !code::set_up(t, person, &plain, &keep, &f.code, now)? {
            return Ok(Err(Sorry::Code));
        }
        tries::clear_short(t, person)?;
        act.note(t, Kind::Ways, "set up codes from an app")?;
        act.warn(t, person, Event::NewCodes)?;
        Ok(Ok(session::raise(t, &main, now)?))
    });
    match done.await? {
        Ok(Some(c)) if f.rd.is_empty() => m.v.proved(&c, "/password"),
        Ok(Some(c)) => m.v.let_in(&c, &f.rd).await,
        Ok(None) => Ok(to("/signin")),
        Err(Sorry::TooMany) => codes_show(&m, &f.rd, &secret, Some(sorry(&m.v.look, Sorry::TooMany))).await,
        Err(_) => {
            let say = m.v.look.lang.t(
                "That is not the code. Is the phone's clock right?",
                "Ese no es el código. ¿Está bien la hora del teléfono?",
            );
            codes_show(&m, &f.rd, &secret, Some(say)).await
        }
    }
}

pub async fn codes_off(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(prove_first("/password"));
    }
    let act = m.v.act();
    let work = move |t: &Transaction| {
        act.still(t)?;
        if t.execute("DELETE FROM codes WHERE person = ?1", [&act.who])? == 1 {
            act.note(t, Kind::Ways, "removed codes from an app")?;
            act.warn(t, &act.who, Event::CodesGone)?;
        }
        Ok(())
    };
    a.store.change(work).await?;
    Ok(to("/password"))
}

// ---- What a YubiKey types ----

fn touch_show(m: &Me, say: Option<&str>) -> Answered {
    Ok(m.v.show(say.is_some(), pages::touch(&m.v.look, say)))
}

pub async fn touch(m: Me) -> Answered {
    if !m.fresh(OPEN) {
        return Ok(prove_first("/touch"));
    }
    let m = m.at("/touch");
    if let Some(r) = m.more_for("/touch").await? {
        return Ok(r);
    }
    touch_show(&m, None)
}

/// On only after a right code, as with an app: secrets of another key would lock its person out.
pub async fn touch_on(m: Me, Form(f): Form<Sent>) -> Answered {
    let m = m.at("/touch");
    let a = &m.v.app;
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(prove_first("/touch"));
    }
    if let Some(r) = m.more_for("/touch").await? {
        return Ok(r);
    }
    let t = |en, es| m.v.look.lang.t(en, es);
    let Some(secret) = key_types::secret(&f.private, &f.secret) else {
        let say = t(
            "The private ID has 12 characters and the secret key 32, only 0-9 and a-f.",
            "El ID privado tiene 12 caracteres y la clave secreta 32, solo 0-9 y a-f.",
        );
        return touch_show(&m, Some(say));
    };
    let (act, main, app) = (m.v.act(), m.main.clone(), a.clone());
    let done = a.store.change(move |t: &Transaction| {
        act.still(t)?;
        let (person, now) = (&act.who, act.now);
        if !tries::take_short(t, person, now)? {
            return Ok(Err(Sorry::TooMany));
        }
        let right = match key_types::typed(&f.code) {
            Some(c) => key_types::add(t, &app.seal, person, &secret, &c, now)?,
            None => false,
        };
        if !right {
            return Ok(Err(Sorry::Code));
        }
        tries::clear_short(t, person)?;
        act.note(t, Kind::Ways, "added a YubiKey's codes")?;
        act.warn(t, person, Event::NewKey)?;
        Ok(Ok(session::raise(t, &main, now)?))
    });
    match done.await? {
        Ok(Some(c)) => m.v.proved(&c, "/password"),
        Ok(None) => Ok(to("/signin")),
        Err(Sorry::TooMany) => touch_show(&m, Some(sorry(&m.v.look, Sorry::TooMany))),
        Err(_) => touch_show(
            &m,
            Some(t(
                "That code does not come from a key with these secrets, or was used already. Touch it again, and check that they are of the same slot.",
                "Ese código no sale de una llave con estos secretos, o ya se usó. Tócala otra vez y mira que sean de la misma ranura.",
            )),
        ),
    }
}

pub async fn touch_off(m: Me, Form(f): Form<Sent>) -> Answered {
    let a = &m.v.app;
    if !m.v.good(&f) || !m.fresh(SEND) {
        return Ok(prove_first("/password"));
    }
    let act = m.v.act();
    let work = move |t: &Transaction| {
        act.still(t)?;
        if key_types::remove(t, &act.who, &f.id)? {
            act.note(t, Kind::Ways, "removed a YubiKey's codes")?;
            act.warn(t, &act.who, Event::KeyGone)?;
        }
        Ok(())
    };
    a.store.change(work).await?;
    Ok(to("/password"))
}
