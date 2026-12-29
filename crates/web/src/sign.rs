// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signing in, the second step, and choosing among the accounts of a browser.

use maud::{Markup, html};

use crate::{Look, Width, bad, encode, hidden, initial, key_form, page};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sorry {
    /// The name, the password, or both: never which.
    Wrong,
    TooMany,
    Busy,
    Key,
    Code,
    Pin,
    /// The session has ended or changed since the page was loaded.
    Stale,
    /// Told only after the right password.
    Waits,
}

pub fn sorry(l: &Look, s: Sorry) -> &str {
    let t = |en, es| l.lang.t(en, es);
    match s {
        Sorry::Wrong => t(
            "That name and password do not go together.",
            "Ese nombre y esa contraseña no van juntos.",
        ),
        Sorry::TooMany => t(
            "Too many tries. Wait a quarter of an hour.",
            "Demasiados intentos. Espera un cuarto de hora.",
        ),
        Sorry::Busy => t(
            "Too busy right now. Try again in a moment.",
            "Demasiada gente ahora mismo. Prueba en un momento.",
        ),
        Sorry::Key => t("That key was not accepted.", "Esa llave no se aceptó."),
        Sorry::Code => t(
            "That code is not right, or was used already.",
            "Ese código no es correcto o ya se usó.",
        ),
        Sorry::Pin => t("That is not its PIN.", "Ese no es su PIN."),
        Sorry::Stale => t(
            "This page was open too long. Try again.",
            "Esta página llevaba demasiado abierta. Prueba otra vez.",
        ),
        Sorry::Waits => t(
            "Your account is waiting for a yes. Ask whoever invited you.",
            "Tu cuenta está esperando el visto bueno. Pregunta a quien te invitó.",
        ),
    }
}

/// `site`: the host or the app it is for, shown so that nobody signs in for something they did not ask for.
pub fn signin(l: &Look, site: Option<&str>, rd: &str, name: &str, say: Option<Sorry>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::One,
        t("Sign in", "Entrar"),
        html! {
            h1 { (t("Sign in", "Entrar")) }
            @if let Some(s) = site { p.lead { (t("to open", "para abrir")) " " strong { (s) } } }
            (bad(say.map(|s| sorry(l, s))))
            (key_form(l, "/signin/key", "/signin/key/ask", rd, t("Use a passkey", "Usar una llave de acceso"), false))
            div.or { (t("or with your password", "o con tu contraseña")) }
            form method="post" action="/signin" {
                (hidden(l, rd))
                label.field { (t("Name or email", "Nombre o correo"))
                    input name="name" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="254" required value=(name); }
                label.field { (t("Password", "Contraseña"))
                    input name="password" type="password" autocomplete="current-password" maxlength="1024" required; }
                label.check { input type="checkbox" name="keep" value="1" checked;
                    (t("Keep me signed in on this device", "Mantener la sesión en este dispositivo")) }
                button.btn.main.full { (t("Sign in", "Entrar")) }
            }
            div.end-links { a href="/forgot" { (t("I forgot my password", "He olvidado mi contraseña")) } }
        },
    )
}

/// `code`, `key`: which of them this person has.
pub fn second(l: &Look, rd: &str, code: bool, key: bool, say: Option<Sorry>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::One,
        t("One more step", "Un paso más"),
        html! {
            h1 { (t("One more step", "Un paso más")) }
            p.lead { (t("This site asks for a second proof that it is you.", "Este sitio pide una segunda prueba de que eres tú.")) }
            (bad(say.map(|s| sorry(l, s))))
            @if !code && !key {
                p { a href="/password" { (t("Password and keys", "Contraseña y llaves")) } }
                p { (t("You have not set up a key or codes yet. Do that first, at home or with a link from the owner.",
                    "Aún no has configurado una llave ni códigos. Hazlo primero, en casa o con un enlace de quien administra.")) }
            }
            @if code {
                form method="post" action="/second/code" {
                    (hidden(l, rd))
                    label.field { (t("Code from your app or YubiKey", "Código de tu app o YubiKey"))
                        input.code name="code" inputmode="numeric" maxlength="64" autocomplete="one-time-code" required autofocus;
                        small { (t("The six digits your authenticator app shows now, or touch your YubiKey.", "Los seis números que muestra ahora tu app de códigos, o toca tu YubiKey.")) } }
                    button.btn.main.full { (t("Continue", "Continuar")) }
                }
            }
            @if code && key { div.or { (t("or", "o")) } }
            @if key { (key_form(l, "/second/key", "/second/key/ask", rd, t("Use a security key", "Usar una llave de seguridad"), !code)) }
            @if code || key { div.end-links { a href="/lost" { (t("I lost my phone or key", "He perdido mi teléfono o llave")) } } }
            div.end-links { a href=(format!("/signin?rd={}", encode(rd))) { (t("Sign in as someone else", "Entrar con otra cuenta")) } }
        },
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asks {
    Nothing,
    Pin,
    Key,
}

#[derive(Debug, Clone)]
pub struct Account {
    /// Its session's id.
    pub id: String,
    pub name: String,
    pub in_use: bool,
    pub asks: Asks,
    pub days_left: i64,
}

fn days(n: i64, none: &str, one: &str, many: &str) -> String {
    match n {
        0 => none.into(),
        1 => one.into(),
        n => format!("{n} {many}"),
    }
}

pub fn accounts(l: &Look, rd: &str, all: &[Account]) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let about = |a: &Account| match a.asks {
        _ if a.in_use => match l.lang {
            crate::Lang::En => format!(
                "Signed in for {}",
                days(a.days_left, "less than a day", "1 more day", "more days")
            ),
            crate::Lang::Es => format!(
                "Sesión abierta {}",
                days(a.days_left, "menos de un día", "1 día más", "días más")
            ),
        },
        Asks::Nothing => t("One click", "Un clic").into(),
        Asks::Pin => t("Asks for its PIN", "Pide su PIN").into(),
        Asks::Key => t("Asks for its key", "Pide su llave").into(),
    };
    let to = |a: &Account| format!("{} {}", t("Switch to", "Cambiar a"), a.name);
    page(
        l,
        Width::Wide,
        t("Switch account", "Cambiar de cuenta"),
        html! {
            h1 { (t("Switch account", "Cambiar de cuenta")) }
            section { ul.rows {
                @for a in all {
                    li.tiled.whole[!a.in_use] {
                        span.tile aria-hidden="true" { (initial(&a.name)) }
                        div.what { strong { (a.name) }
                            @if a.in_use { span.state { (t("in use", "en uso")) } }
                            span { (about(a)) } }
                        div.do {
                            form method="post" action="/accounts/forget" { (hidden(l, "")) input type="hidden" name="id" value=(a.id);
                                button.link { (t("Forget", "Olvidar")) } }
                            @if !a.in_use {
                                @if a.asks == Asks::Nothing {
                                    form method="post" action="/accounts/switch" { (hidden(l, rd)) input type="hidden" name="id" value=(a.id);
                                        button.btn.over aria-label=(to(a)) { (t("Switch", "Cambiar")) } }
                                } @else {
                                    a.btn.over aria-label=(to(a)) href=(format!("/accounts/prove?id={}&rd={}", a.id, encode(rd))) { (t("Switch", "Cambiar")) }
                                }
                            }
                        }
                    }
                }
            } }
            p { a.btn href=(format!("/signin?rd={}", encode(rd))) { (t("Add another account", "Añadir otra cuenta")) } }
            form method="post" action="/signout" { (hidden(l, ""))
                button.link.bad { (t("Sign out of all", "Cerrar todas las sesiones")) } }
        },
    )
}

/// Before switching to an account that asks for its PIN or key. `can`: it has a key.
pub fn prove(l: &Look, rd: &str, a: &Account, can: bool, say: Option<Sorry>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::One,
        &a.name,
        html! {
            h1 { (t("Switch to", "Cambiar a")) " " (a.name) }
            (bad(say.map(|s| sorry(l, s))))
            @if a.asks == Asks::Key && !can {
                p { (t("It asks for its key, and has none yet. Sign in to it with its password instead.",
                    "Pide su llave, y aún no tiene ninguna. Entra en ella con su contraseña.")) }
                a.btn.main.full href=(format!("/signin?rd={}", encode(rd))) { (t("Sign in", "Entrar")) }
            } @else if a.asks == Asks::Key {
                (key_form(l, &format!("/accounts/switch/key?id={}", a.id), &format!("/accounts/switch/key/ask?id={}", a.id),
                    rd, t("Use its key", "Usar su llave"), true))
            } @else {
                form method="post" action="/accounts/switch" {
                    (hidden(l, rd))
                    input type="hidden" name="id" value=(a.id);
                    label.field { "PIN" input name="pin" type="password" autocomplete="off" maxlength="64" required autofocus; }
                    button.btn.main.full { (t("Switch", "Cambiar")) }
                }
            }
            div.end-links { a href="/accounts" { (t("Back", "Volver")) } }
        },
    )
}

/// After a button on a page that was too old to be believed.
/// `stale`: they pressed the button already, on a page that was too old.
pub fn signout(l: &Look, stale: bool) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::One,
        t("Sign out", "Cerrar sesión"),
        html! {
            @if stale {
                h1 { (t("You are still signed in", "Tu sesión sigue abierta")) }
                p.lead { (sorry(l, Sorry::Stale)) }
            } @else {
                h1 { (t("Sign out?", "¿Cerrar sesión?")) }
                p.lead { (t("Of every account in this browser.", "De todas las cuentas de este navegador.")) }
            }
            form method="post" action="/signout" { (hidden(l, "")) button.btn.main.full { (t("Sign out", "Cerrar sesión")) } }
            div.end-links { a href="/me" { (t("Back", "Volver")) } }
        },
    )
}

pub fn refused(l: &Look, site: &str, rd: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::One,
        t("Not for this account", "No con esta cuenta"),
        html! {
            h1 { (t("Not for this account", "No con esta cuenta")) }
            p.lead { @if let Some(w) = &l.who { strong { (w) } " " }
                (t("may not open", "no puede abrir")) " " strong { (site) } "." }
            a.btn.main.full href=(format!("/accounts?rd={}", encode(rd))) { (t("Use another account", "Usar otra cuenta")) }
        },
    )
}

/// Not signed in yet: the first time with name and password also shows that both are known.
pub fn joined(l: &Look, name: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Your account is made", "Tu cuenta está creada");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            p.lead { (t("Your name is", "Tu nombre es")) " " strong { (name) } ". "
                (t("Sign in with it and the password you just chose.", "Entra con él y la contraseña que acabas de elegir.")) }
            a.btn.main.full href="/signin" { (t("Sign in", "Entrar")) }
        },
    )
}

/// A plain message: an error, or that something is done.
pub fn message(l: &Look, title: &str, text: &str) -> Markup {
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            p.lead { (text) }
            a.btn.main.full href="/" { (l.lang.t("Continue", "Continuar")) }
        },
    )
}
