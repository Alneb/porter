// SPDX-License-Identifier: AGPL-3.0-or-later
//! The gate's own pages, on Jellyfin's address, in porter's look.

use maud::{DOCTYPE, Markup, html};
use web::Lang;

pub const SCRIPT: &str = include_str!("signin.js");

pub struct Look<'a> {
    pub base: &'a str,
    pub lang: Lang,
}

fn frame(l: &Look, title: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang=(l.lang.code()) data-theme="auto" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " · Jellyfin" }
                link rel="stylesheet" href={ (l.base) "/_/style.css" };
            }
            body {
                header.top { span.brand { "Jellyfin" } }
                main.one { h1 { (title) } (body) }
                footer { "porter" }
            }
        }
    }
}

fn by_form(l: &Look) -> Markup {
    let text = l.lang.t(
        "Use a Jellyfin name and password",
        "Usar un nombre y contraseña de Jellyfin",
    );
    html! { div.end-links { a href={ (l.base) "/form" } { (text) } } }
}

/// Not signed in: porter, or a password of Jellyfin's own.
pub fn choose(l: &Look) -> Markup {
    let title = l.lang.t("Sign in to Jellyfin", "Entrar en Jellyfin");
    frame(
        l,
        title,
        html! {
            a.btn.main.full href={ (l.base) "/start?go=1" } { (l.lang.t("Sign in", "Entrar")) }
            (by_form(l))
        },
    )
}

/// Porter knows them: `signin.js` collects the token and opens Jellyfin.
pub fn entering(l: &Look, csrf: &str) -> Markup {
    frame(
        l,
        l.lang.t("Opening Jellyfin", "Abriendo Jellyfin"),
        html! {
            p #status role="status" data-base=(l.base) data-csrf=(csrf) { (l.lang.t("Signing you in…", "Entrando…")) }
            noscript { p { (l.lang.t("Jellyfin needs JavaScript.", "Jellyfin necesita JavaScript.")) } }
            script src={ (l.base) "/_/signin.js" } {}
        },
    )
}

pub fn code(l: &Look, csrf: &str, code: Option<&str>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let minutes = crate::codes::VALID_MINUTES;
    frame(
        l,
        t("Code for an app", "Código para una app"),
        html! {
            @if let Some(c) = code {
                p.lead { (t("In the app, type your Jellyfin name and this code as the password:",
                    "En la app, escribe tu nombre de Jellyfin y este código como contraseña:")) }
                p.mono.one-time { (c) }
                p { (t("It works once. Minutes left:", "Sirve una vez. Minutos que quedan:")) " " (minutes) }
            } @else {
                p.lead { (t("For apps that ask for a name and password: a code to use instead of the password.",
                    "Para apps que piden nombre y contraseña: un código en lugar de la contraseña.")) }
            }
            form method="post" action={ (l.base) "/code" } {
                input type="hidden" name="csrf" value=(csrf);
                button.btn.main.full { @if code.is_some() { (t("New code", "Código nuevo")) } @else { (t("Make a code", "Crear un código")) } }
            }
        },
    )
}

pub fn message(l: &Look, title: (&str, &str), text: (&str, &str)) -> Markup {
    frame(
        l,
        l.lang.t(title.0, title.1),
        html! { p.lead { (l.lang.t(text.0, text.1)) } (by_form(l)) },
    )
}
