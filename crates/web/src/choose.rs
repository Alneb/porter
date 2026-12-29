// SPDX-License-Identifier: AGPL-3.0-or-later
//! Which account an app gets (docs/SWITCHING.md), and the proof that account still needs.

use maud::{Markup, html};

use crate::sign::{Sorry, sorry};
use crate::{Look, Width, bad, encode, hidden, initial, key_form, page};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    Nothing,
    /// Signing in anew.
    SignIn,
    Pin,
    /// Its key, whatever else it has.
    Key,
    /// A second factor: what it has.
    Second {
        code: bool,
        key: bool,
    },
    /// It may not open this app.
    Never,
}

#[derive(Debug, Clone)]
pub struct Choice {
    /// Its session's id.
    pub id: String,
    pub name: String,
    pub last: bool,
    /// The one this browser uses now: only that one can be changed.
    pub in_use: bool,
    pub needs: Needs,
}

/// `ask`: the app's request, sealed.
pub fn choose(l: &Look, app: &str, ask: &str, all: &[Choice]) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let about = |c: &Choice| match c.needs {
        Needs::Never => t("May not open it", "No puede abrirla"),
        _ if c.last => t("Used last time", "La última que usaste"),
        Needs::Nothing => t("One click", "Un clic"),
        Needs::SignIn => t("Signs in again", "Vuelve a iniciar sesión"),
        Needs::Pin => t("Asks for its PIN", "Pide su PIN"),
        Needs::Key => t("Asks for its key", "Pide su llave"),
        Needs::Second { .. } => t("Asks for a second proof", "Pide una segunda prueba"),
    };
    let title = t("Choose an account", "Elige una cuenta");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            p.lead { (t("to sign in to", "para entrar en")) " " strong { (app) } }
            ul.rows.go.choose { @for c in all { li {
                @let inside = html! {
                    span.tile aria-hidden="true" { (initial(&c.name)) }
                    strong { (c.name) } span { (about(c)) }
                };
                @if c.needs == Needs::Never { div.off { (inside) } }
                @else { form method="post" action="/app" { (hidden(l, ask)) input type="hidden" name="id" value=(c.id); button { (inside) } } }
            } } }
            div.end-links {
                a href=(format!("/signin?rd={}", encode(&back(l, ask)))) { (t("Use another account", "Usar otra cuenta")) }
                form method="post" action="/app/cancel" { (hidden(l, ask)) button.link { (t("Cancel", "Cancelar")) } }
            }
        },
    )
}

fn back(l: &Look, ask: &str) -> String {
    format!("{}/app?ask={ask}", l.origin)
}

pub fn prove(l: &Look, app: &str, ask: &str, c: &Choice, say: Option<Sorry>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let (pin, code, key) = match c.needs {
        Needs::Pin => (true, false, false),
        Needs::Key => (false, false, true),
        Needs::Second { code, key } => (false, code, key),
        _ => (false, false, false),
    };
    let form = |name: &str, label: &str, code: bool| {
        html! { form method="post" action="/app" {
            (hidden(l, ask)) input type="hidden" name="id" value=(c.id);
            label.field { (label)
                @if code { input.code name=(name) inputmode="numeric" maxlength="64" autocomplete="one-time-code" required autofocus; }
                @else { input name=(name) type="password" autocomplete="off" maxlength="64" required autofocus; } }
            button.btn.main.full { (t("Continue", "Continuar")) }
        } }
    };
    page(
        l,
        Width::One,
        &c.name,
        html! {
            h1 { (t("One more step", "Un paso más")) }
            p.lead { (t("to sign in to", "para entrar en")) " " strong { (app) } " " (t("as", "como")) " " strong { (c.name) } }
            (bad(say.map(|s| sorry(l, s))))
            @if pin { (form("pin", "PIN", false)) }
            @if code { (form("code", t("Code from your app or YubiKey", "Código de tu app o YubiKey"), true)) }
            @if code && key { div.or { (t("or", "o")) } }
            @if key { (key_form(l, &format!("/app/key?id={}", c.id), &format!("/app/key/ask?id={}", c.id), ask, t("Use a security key", "Usar una llave de seguridad"), !code)) }
            @if !pin && !code && !key { p { (t("This account has no key or codes yet, and this app asks for one.", "Esta cuenta aún no tiene llave ni códigos, y esta app los pide.")) }
                @let back = encode(&back(l, ask));
                @if c.in_use { a.btn.main.full href=(format!("/codes?rd={back}")) { (t("Set up codes now", "Configurar códigos ahora")) } }
                @else { a.btn.main.full href=(format!("/signin?rd={back}")) { (t("Sign in with it to set one up", "Entrar con ella para configurarlos")) } } }
            div.end-links { a href=(format!("/app?ask={ask}&choose=1")) { (t("Use another account", "Usar otra cuenta")) } }
        },
    )
}

/// On the way to an app on this phone: browsers do not go there straight from a form.
pub fn onward(l: &Look, app: &str, place: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::One,
        app,
        html! {
            h1 { (app) }
            p.lead { (t("Opening the app.", "Abriendo la app.")) }
            a.btn.main.full href=(place) { (t("Continue", "Continuar")) }
        },
    )
}
