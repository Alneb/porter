// SPDX-License-Identifier: AGPL-3.0-or-later
//! What somebody says about themselves, their email, and setting up codes from an app.

use std::collections::BTreeMap;

use maud::{Markup, PreEscaped, html};

use crate::{Look, Width, back_to, bad, hidden, page};

fn back(l: &Look) -> Markup {
    back_to("/me", l.lang.t("My account", "Mi cuenta"))
}

pub struct Email<'a> {
    pub now: Option<&'a str>,
    pub ok: bool,
    /// Each with whether it was confirmed.
    pub backups: &'a [(&'a str, bool)],
    /// Porter can send any.
    pub mail: bool,
}

/// `whose`: a person's id and name, when the owner changes it for them.
pub fn about(
    l: &Look,
    whose: Option<(&str, &str)>,
    v: &BTreeMap<String, String>,
    e: &Email,
    say: Option<&str>,
    saved: bool,
) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let get = |k: &str| v.get(k).map_or("", String::as_str);
    let field = |k: &str, label: &str, kind: &str, help: &str| {
        html! {
            label.field { (label) input name=(k) type=(kind) value=(get(k)) maxlength="200"; @if !help.is_empty() { small { (help) } } }
        }
    };
    let title = whose.map_or(t("About you", "Sobre ti"), |w| w.1);
    page(
        l,
        Width::Wide,
        title,
        html! {
            @match whose { None => (back(l)), Some((id, name)) => p.back { a href=(format!("/people/one?id={id}")) { "‹ " (name) } } }
            h1 { (title) }
            p.lead { (t("All optional. Each app only gets what it is set up to ask for.", "Todo es opcional. Cada app solo recibe lo que está configurada para pedir.")) }
            (bad(say))
            @if saved { div.say role="status" { p { (t("Saved.", "Guardado.")) } } }
            section { h2 { (t("Email", "Correo")) } ul.rows { li {
                div.what { strong { (e.now.unwrap_or(t("None", "Ninguno"))) }
                    span { @if e.now.is_some() { @if e.ok { (t("Confirmed. Used if you forget your password.", "Confirmado. Se usa si olvidas la contraseña.")) }
                        @else { (t("Not confirmed yet.", "Sin confirmar todavía.")) } } } }
                div.do { a.btn href=(match whose { None => "/email".to_string(), Some((id, _)) => format!("/people/email?id={id}") }) { (t("Change", "Cambiar")) } }
            }
                @for (email, ok) in e.backups { li {
                    div.what { strong { (email) } span.state { (t("backup", "de respaldo")) }
                        span { @if *ok { (t("Confirmed. Links and warnings go there too.", "Confirmado. Los enlaces y avisos van también ahí.")) }
                            @else { (t("Not confirmed yet. No mail? Add it again.", "Sin confirmar todavía. ¿No llega el correo? Añádelo otra vez.")) } } }
                    @if whose.is_none() { div.do { form method="post" action="/email/backup/remove" { (hidden(l, "")) input type="hidden" name="email" value=(email);
                        button.link.bad { (t("Remove", "Quitar")) } } } }
                } }
                @if whose.is_none() && e.mail && e.backups.len() < 3 { li {
                    div.what { strong { (t("Backup email", "Correo de respaldo")) }
                        span { (t("Gets you back in if you lose your main mailbox too.", "Te deja volver a entrar si pierdes también tu correo principal.")) } }
                    div.do { a.btn href="/email/backup" { (t("Add", "Añadir")) } }
                } }
            } }
            form.form method="post" action=(if whose.is_some() { "/people/about" } else { "/about" }) { (hidden(l, ""))
                @if let Some((id, _)) = whose { input type="hidden" name="id" value=(id); }
                (field("name", t("Full name", "Nombre completo"), "text", t("What apps show to others. Empty: the sign-in name.", "Lo que las apps muestran a los demás. Vacío: el nombre de acceso.")))
                div.two { (field("given_name", t("First name", "Nombre"), "text", "")) (field("family_name", t("Family name", "Apellidos"), "text", "")) }
                details { summary { (t("More", "Más")) }
                    div.two { (field("middle_name", t("Middle name", "Segundo nombre"), "text", "")) (field("nickname", t("Nickname", "Apodo"), "text", "")) }
                    div.two { (field("birthdate", t("Date of birth", "Fecha de nacimiento"), "date", "")) (field("gender", t("Gender", "Género"), "text", "")) }
                    (field("phone_number", t("Phone", "Teléfono"), "tel", t("With the country: +34 600 000 000", "Con el país: +34 600 000 000")))
                    label.field { (t("Address", "Dirección")) textarea name="address" rows="3" maxlength="500" { (get("address")) } }
                    div.two { (field("locale", t("Language", "Idioma"), "text", "es-ES")) (field("zoneinfo", t("Time zone", "Zona horaria"), "text", "Europe/Madrid")) }
                    (field("website", t("Website", "Página web"), "url", "https://…"))
                    (field("profile", t("Profile page", "Página de perfil"), "url", ""))
                    (field("picture", t("Picture", "Foto"), "url", t("The address of a picture.", "La dirección de una imagen.")))
                }
                button.btn.main { (t("Save", "Guardar")) }
            }
        },
    )
}

pub fn email(l: &Look, whose: Option<(&str, &str)>, now: &str, mail: bool, say: Option<&str>, sent: bool) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("New email", "Correo nuevo");
    let back = whose.map_or("/about".to_string(), |(id, _)| format!("/people/about?id={id}"));
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) } @if let Some((_, name)) = whose { p.lead { (name) } }
            (bad(say))
            @if sent {
                p.lead { @if mail { (t("A link is on its way to the new address. It counts once the link is pressed; until then the old one stays.",
                    "Un enlace va de camino a la dirección nueva. Contará cuando se pulse; hasta entonces sigue la anterior.")) }
                    @else { (t("Saved. It cannot be confirmed, because this server sends no mail.", "Guardado. No se puede confirmar, porque este servidor no envía correo.")) } }
            } @else {
                form method="post" action=(if whose.is_some() { "/people/email" } else { "/email" }) { (hidden(l, ""))
                    @if let Some((id, _)) = whose { input type="hidden" name="id" value=(id); }
                    label.field { (t("Email", "Correo")) input name="email" type="email" autocomplete="email" maxlength="254" value=(now) required;
                        @if !now.is_empty() { small { (t("The old address is told.", "Se avisa a la dirección anterior.")) } } }
                    button.btn.main.full { (t("Continue", "Continuar")) }
                }
            }
            div.end-links { a href=(back) { (t("Back", "Volver")) } }
        },
    )
}

pub fn backup(l: &Look, typed: &str, say: Option<&str>, sent: bool) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Backup email", "Correo de respaldo");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            (bad(say))
            @if sent {
                p.lead { (t("A link is on its way there. The address counts once the link is pressed.", "Un enlace va de camino. La dirección contará cuando se pulse.")) }
            } @else {
                p.lead { (t("A mailbox somewhere else is best: whoever reads it can set a new password for you.",
                    "Mejor un buzón en otro sitio: quien lo lea puede ponerte una contraseña nueva.")) }
                form method="post" action="/email/backup" { (hidden(l, ""))
                    label.field { (t("Email", "Correo")) input name="email" type="email" autocomplete="off" maxlength="254" value=(typed) required;
                        small { (t("Your other addresses are told.", "Se avisa a tus otras direcciones.")) } }
                    button.btn.main.full { (t("Continue", "Continuar")) }
                }
            }
            div.end-links { a href="/about" { (t("Back", "Volver")) } }
        },
    )
}

/// A QR code as squares: (columns, dark or not). Black on white in both themes, or phones do not read it.
fn qr(width: usize, dark: &[bool]) -> Markup {
    let mut path = String::new();
    for (i, _) in dark.iter().enumerate().filter(|(_, d)| **d) {
        path.push_str(&format!("M{} {}h1v1h-1z", i % width + 4, i / width + 4));
    }
    let side = width + 8;
    PreEscaped(format!(
        r##"<svg class="qr" viewBox="0 0 {side} {side}" width="240" height="240" role="img" aria-label="QR" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h{side}v{side}H0z"/><path fill="#000" d="{path}"/></svg>"##
    ))
}

/// `sealed`: the secret, for the form to bring back.
/// `rd`: where they were going, when they were sent here on the way.
pub fn codes(
    l: &Look,
    rd: &str,
    secret: &str,
    sealed: &str,
    code: (usize, &[bool]),
    had: bool,
    say: Option<&str>,
) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Codes from an app", "Códigos de una app");
    let parts: Vec<String> = secret
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            p.lead { (t("Scan this with an authenticator app, then type the code it shows.", "Escanea esto con una app de códigos y escribe el código que muestre.")) }
            (bad(say))
            (qr(code.0, code.1))
            p.muted { (t("Or type it in:", "O escríbelo:")) " " span.mono { (parts.join(" ")) } }
            form method="post" action="/codes" { (hidden(l, rd)) input type="hidden" name="prompt" value=(sealed);
                label.field { (t("The code it shows now", "El código que muestra ahora"))
                    input.code name="code" inputmode="numeric" maxlength="7" autocomplete="one-time-code" required; }
                button.btn.main.full { (t("Turn on", "Activar")) } }
            @if had { p.muted { (t("The app you used until now stops working when you turn this on.", "La app que usabas deja de servir al activar esto.")) } }
            div.end-links { a href="/password" { (t("Back", "Volver")) } }
        },
    )
}

/// A YubiKey's own secrets, and a code to show they are its.
pub fn touch(l: &Look, say: Option<&str>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Codes a YubiKey types", "Códigos que escribe una YubiKey");
    let field = |name: &str, label: &str, long: &str| {
        html! { label.field { (label) input.mono name=(name) maxlength=(long) autocomplete="off" autocapitalize="off" spellcheck="false" required; } }
    };
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            p.lead { (t("Porter checks them itself, so it needs the two secrets that were written to the key.",
                "Porter los comprueba por sí mismo, así que necesita los dos secretos que se escribieron en la llave.")) }
            (bad(say))
            form method="post" action="/touch" { (hidden(l, ""))
                (field("private", t("Private ID", "ID privado"), "24"))
                (field("secret", t("Secret key", "Clave secreta"), "64"))
                label.field { (t("Now touch the key here", "Ahora toca la llave aquí"))
                    input.code name="code" maxlength="64" autocomplete="off" autocapitalize="off" spellcheck="false" required; }
                button.btn.main.full { (t("Turn on", "Activar")) } }
            p.muted { (t("You do not have them? This writes new ones to the long touch and shows them. What was there before stops working:",
                "¿No los tienes? Esto escribe unos nuevos en el toque largo y los muestra. Lo que hubiera antes deja de servir:")) }
            p { span.mono { "ykman otp yubiotp 2 --serial-public-id --generate-private-id --generate-key" } }
            div.end-links { a href="/password" { (t("Back", "Volver")) } }
        },
    )
}
