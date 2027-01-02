// SPDX-License-Identifier: AGPL-3.0-or-later
//! "My account": password and keys, codes, what switching asks for, and devices.

use maud::{Markup, html};

use crate::sign::{Asks, Sorry};
use crate::{Lang, Look, Width, act, back_to, bad, hidden, key_form, page, sign};

/// Year, month and day in UTC, from the days since 1970 (Howard Hinnant's `civil_from_days`).
pub fn civil(at: i64) -> (i64, i64, i64) {
    let z = at.div_euclid(86400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

pub fn day(l: &Look, at: i64) -> String {
    date(l.lang, at)
}

pub fn date(l: Lang, at: i64) -> String {
    let (y, m, d) = civil(at);
    let names = match l {
        Lang::En => [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ],
        Lang::Es => [
            "enero",
            "febrero",
            "marzo",
            "abril",
            "mayo",
            "junio",
            "julio",
            "agosto",
            "septiembre",
            "octubre",
            "noviembre",
            "diciembre",
        ],
    };
    let name = usize::try_from(m - 1).ok().and_then(|i| names.get(i)).unwrap_or(&"?");
    match l {
        Lang::En => format!("{d} {name} {y}"),
        Lang::Es => format!("{d} de {name} de {y}"),
    }
}

fn back(l: &Look, href: &str) -> Markup {
    back_to(href, l.lang.t("My account", "Mi cuenta"))
}

/// `guest`: may delete their own account. `tokens`: may have app tokens.
pub fn hub(l: &Look, keys: usize, codes: bool, sessions: usize, guest: bool, tokens: bool) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let ways = match (keys, codes) {
        (0, false) => t("Password", "Contraseña").to_string(),
        (n, c) => {
            let keys = match n {
                0 => String::new(),
                1 => t(", 1 key", ", 1 llave").into(),
                n => format!(", {n} {}", t("keys", "llaves")),
            };
            let codes = if c { t(", codes", ", códigos") } else { "" };
            format!("{}{keys}{codes}", t("Password", "Contraseña"))
        }
    };
    page(
        l,
        Width::Wide,
        t("My account", "Mi cuenta"),
        html! {
            h1 { (t("My account", "Mi cuenta")) }
            section { ul.rows.go {
                li { a href="/about" { strong { (t("About you", "Sobre ti")) } span { (t("Your name, email and what apps are told", "Tu nombre, tu correo y lo que saben las apps")) } } }
                li { a href="/password" { strong { (t("Password and keys", "Contraseña y llaves")) } span { (ways) } } }
                @if tokens { li { a href="/tokens" { strong { (t("App tokens", "Claves de apps")) } span { (t("For apps that cannot open the sign-in page", "Para apps que no pueden abrir la página de acceso")) } } } }
                li { a href="/devices" { strong { (t("Devices", "Dispositivos")) }
                    span { (t("Signed in now:", "Con sesión ahora:")) " " (sessions) } } }
            } }
            div.act {
                form method="post" action="/signout" { (hidden(l, "")) button.btn { (t("Sign out", "Cerrar sesión")) } }
                a.link href="/everywhere" { (t("Sign out everywhere", "Cerrar sesión en todas partes")) }
                @if guest { a.link.bad href="/leave" { (t("Delete my account", "Borrar mi cuenta")) } }
            }
        },
    )
}

/// `told`: apps that end their own session. `stay`: those that cannot be told.
pub fn everywhere(l: &Look, told: &[String], stay: &[String]) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Sign out everywhere", "Cerrar sesión en todas partes");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            p.lead { (t("On every device. App tokens go on working.", "En todos los dispositivos. Las claves de apps siguen funcionando.")) }
            @if !told.is_empty() { p { (t("Signed out within a minute:", "Se cierran en un minuto:")) " " (told.join(", ")) "." } }
            @if !stay.is_empty() { p { (t("These cannot be told. If you use them, sign out there too:", "A estas no se les puede avisar. Si las usas, cierra la sesión también allí:")) " " strong { (stay.join(", ")) } "." } }
            form method="post" action="/everywhere" { (hidden(l, "")) button.btn.main.full { (title) } }
            div.end-links { a href="/me" { (t("Back", "Volver")) } }
        },
    )
}

pub fn leave(l: &Look) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Delete my account", "Borrar mi cuenta");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            p.lead { (t("You are signed out everywhere, and what is known about you here is deleted: email, details, password, keys. What you have inside the apps is locked, and whoever invited you is told and can delete it. This cannot be undone.",
                "Se cierra tu sesión en todas partes y se borra lo que se sabe de ti aquí: correo, datos, contraseña, llaves. Lo que tengas dentro de las apps se bloquea, y se avisa a quien te invitó, que puede borrarlo. No se puede deshacer.")) }
            form method="post" action="/leave" { (hidden(l, "")) button.btn.main.bad.full { (t("Delete it for good", "Borrarla para siempre")) } }
            div.end-links { a href="/me" { (t("Back", "Volver")) } }
        },
    )
}

pub fn key_name(l: &Look, id: &str, name: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Name of the key", "Nombre de la llave");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            form method="post" action="/keys/name" { (hidden(l, "")) input type="hidden" name="id" value=(id);
                label.field { (t("Name", "Nombre")) input name="name" maxlength="40" required value=(name); }
                button.btn.main.full { (t("Save", "Guardar")) }
            }
            div.end-links { a href="/password" { (t("Back", "Volver")) } }
        },
    )
}

#[derive(Debug, Clone)]
pub struct Key {
    pub id: String,
    pub name: String,
    pub used: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Ways {
    pub password_at: Option<i64>,
    pub keys: Vec<Key>,
    pub codes_at: Option<i64>,
    /// YubiKeys whose typed codes count: what those begin with, and the last use.
    pub touches: Vec<(String, Option<i64>)>,
    pub asks: Asks,
    pub not_home: bool,
    /// May set up a first key or codes from here.
    pub may_add: bool,
    /// Or else after a code from their mailbox.
    pub by_mail: bool,
    /// Set in the server's configuration, so not a choice here.
    pub always_key: bool,
    /// Seconds a key counts for when switching here.
    pub remember: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Say {
    Saved,
    Short,
    Differ,
    Sorry(Sorry),
}

fn say(l: &Look, s: Option<Say>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    match s {
        None => html! {},
        Some(Say::Saved) => html! { div.say role="status" { p { (t("Saved.", "Guardado.")) } } },
        Some(Say::Short) => bad(Some(t(
            "A password has 10 to 256 characters, a PIN at least 6.",
            "Una contraseña tiene de 10 a 256 caracteres, un PIN al menos 6.",
        ))),
        Some(Say::Differ) => bad(Some(t("The two are not the same.", "Las dos no son iguales."))),
        Some(Say::Sorry(s)) => bad(Some(sign::sorry(l, s))),
    }
}

pub fn ways(l: &Look, w: &Ways, s: Option<Say>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let pick = |v: &str, on: bool, title: &str, help: &str| {
        html! {
            label.pick { input type="radio" name="ask" value=(v) checked[on]; span { (title) small { (help) } } }
        }
    };
    page(
        l,
        Width::Wide,
        t("Password and keys", "Contraseña y llaves"),
        html! {
            (back(l, "/me"))
            h1 { (t("Password and keys", "Contraseña y llaves")) }
            (say(l, s))
            section { h2 { (t("Password", "Contraseña")) } ul.rows { li {
                div.what { strong { (t("Password", "Contraseña")) }
                    span { @match w.password_at {
                        Some(at) => { (t("Changed on", "Cambiada el")) " " (day(l, at)) }
                        None => { (t("None: a key signs you in", "Ninguna: entras con una llave")) }
                    } } }
                div.do { a.btn href="/password/new" { (t("Change", "Cambiar")) } }
            } } }
            section { h2 { (t("Keys", "Llaves")) " " small { (w.keys.len()) } }
                p.about { (t("One of these is enough to sign in, without a password.", "Con una de estas basta para entrar, sin contraseña.")) }
                ul.rows { @for k in &w.keys { li {
                    div.what { strong { (k.name) }
                        span { @match k.used {
                            Some(at) => { (t("Used on", "Usada el")) " " (day(l, at)) }
                            None => { (t("Not used yet", "Sin usar todavía")) }
                        } } }
                    div.do { a.link href=(format!("/keys/name?id={}", k.id)) { (t("Rename", "Renombrar")) } (act(l, "/keys/remove", &k.id, t("Remove", "Quitar"), "link bad")) }
                } } }
                @if w.may_add { (key_form(l, "/keys/add", "/keys/add/ask", "", t("Add a key", "Añadir llave"), false)) }
                @else if w.by_mail { a.btn href="/mailed?rd=/password" { (t("Add a key", "Añadir llave")) } }
                @else { p.about { (t("To set up a first key or code away from home, confirm your email first, under \"About you\".",
                    "Para configurar la primera llave o el primer código fuera de casa, confirma antes tu correo en «Sobre ti».")) } }
            }
            section { h2 { (t("Codes from an app", "Códigos de una app")) } ul.rows { li {
                div.what { strong { (t("Authenticator app", "App de códigos")) }
                    span { @match w.codes_at {
                        Some(at) => { (t("Set up on", "Configurada el")) " " (day(l, at)) }
                        None => { (t("Not set up", "Sin configurar")) }
                    } } }
                div.do {
                    @if w.codes_at.is_some() { form method="post" action="/codes/remove" { (hidden(l, "")) button.link.bad { (t("Remove", "Quitar")) } } }
                    a.btn href="/codes" { @if w.codes_at.is_some() { (t("Set up again", "Configurar de nuevo")) } @else { (t("Set up", "Configurar")) } }
                }
            } } }
            section { h2 { (t("Codes a YubiKey types", "Códigos que escribe una YubiKey")) }
                p.about { (t("Touch it wherever a code is asked for. Where you can, use it as a key instead: that also protects you from a false page.",
                    "Tócala donde se pida un código. Si puedes, úsala mejor como llave: eso además te protege de una página falsa.")) }
                ul.rows { @for (public, used) in &w.touches { li {
                    div.what { strong { "YubiKey " (public) }
                        span { @match used {
                            Some(at) => { (t("Used on", "Usada el")) " " (day(l, *at)) }
                            None => { (t("Not used yet", "Sin usar todavía")) }
                        } } }
                    div.do { (act(l, "/touch/remove", public, t("Remove", "Quitar"), "link bad")) }
                } } }
                a.btn href="/touch" { (t("Add a YubiKey", "Añadir una YubiKey")) }
            }
            section { h2 { (t("Switching to this account", "Cambiar a esta cuenta")) }
                @if w.always_key {
                    p.about { @if w.remember > 0 {
                        (t("Asks for your key, at home too, unless you used it in this browser a short while ago:",
                            "Pide tu llave, también en casa, salvo si la usaste hace poco en este navegador:"))
                        " " ((w.remember + 3599) / 3600) " " (t("hours at most.", "horas como mucho."))
                    } @else {
                        (t("Always asks for your key, at home too.", "Pide siempre tu llave, también en casa."))
                    } " " (t("The server's configuration says so.", "Lo dice la configuración del servidor.")) }
                } @else {
                    p.about { (t("What another account in this browser needs to switch to this one.", "Lo que otra cuenta de este navegador necesita para cambiar a esta.")) }
                    form.form method="post" action="/switching" { (hidden(l, ""))
                        fieldset { legend { (t("Ask for", "Pedir")) }
                            (pick("nothing", w.asks == Asks::Nothing, t("Nothing", "Nada"), t("One click is enough.", "Basta un clic.")))
                            (pick("pin", w.asks == Asks::Pin, "PIN", t("At least six characters.", "Al menos seis caracteres.")))
                            (pick("key", w.asks == Asks::Key, t("A key", "Una llave"), t("One of the keys above.", "Una de las llaves de arriba."))) }
                        label.field { (t("New PIN", "PIN nuevo")) input name="pin" type="password" autocomplete="off" maxlength="64";
                            small { (t("Only if you chose a PIN.", "Solo si elegiste un PIN.")) } }
                        label.pick { input type="checkbox" name="not_home" value="1" checked[w.not_home];
                            span { (t("Not on the home network", "No en la red de casa"))
                                small { (t("At home, switching asks for nothing.", "En casa, cambiar no pide nada.")) } } }
                        button.btn.main { (t("Save", "Guardar")) }
                    }
                }
            }
        },
    )
}

pub fn new_password(l: &Look, s: Option<Say>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let field = |name: &str, label: &str, help: &str| {
        html! {
            label.field { (label) input name=(name) type="password" autocomplete="new-password" maxlength="1024" required;
                @if !help.is_empty() { small { (help) } } }
        }
    };
    page(
        l,
        Width::One,
        t("New password", "Contraseña nueva"),
        html! {
            h1 { (t("New password", "Contraseña nueva")) }
            p.lead { (t("Every other device is signed out.", "Se cierra la sesión en los demás dispositivos.")) }
            (say(l, s))
            form method="post" action="/password/new" { (hidden(l, ""))
                (field("password", t("New password", "Contraseña nueva"), t("At least 10 characters. A few unrelated words work well.", "Al menos 10 caracteres. Unas cuantas palabras sin relación van bien.")))
                (field("again", t("The same again", "Otra vez la misma"), ""))
                button.btn.main.full { (t("Save", "Guardar")) }
            }
            div.end-links { a href="/password" { (t("Back", "Volver")) } }
        },
    )
}

/// Before changing a way in: proof again, unless there was one minutes ago.
pub fn again(l: &Look, then: &str, password: bool, code: bool, key: bool, s: Option<Say>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::One,
        t("Is it still you?", "¿Sigues siendo tú?"),
        html! {
            h1 { (t("Is it still you?", "¿Sigues siendo tú?")) }
            p.lead { (t("Ways to sign in are only changed right after a proof.", "Las formas de entrar solo se cambian justo después de una prueba.")) }
            (say(l, s))
            @if key { (key_form(l, "/again/key", "/again/key/ask", then, t("Use your key", "Usar tu llave"), true)) }
            @if key && (code || password) { div.or { (t("or", "o")) } }
            @if code || password {
                form method="post" action="/again" { (hidden(l, then))
                    @if code {
                        label.field { (t("Code from your app or YubiKey", "Código de tu app o YubiKey"))
                            input.code name="code" inputmode="numeric" maxlength="64" autocomplete="one-time-code" required; }
                    } @else {
                        label.field { (t("Password", "Contraseña"))
                            input name="password" type="password" autocomplete="current-password" maxlength="1024" required; }
                    }
                    button.btn.full.main[!key] { (t("Continue", "Continuar")) }
                }
            }
            div.end-links { a href="/me" { (t("Back", "Volver")) } }
        },
    )
}

/// A code from the mailbox, for whoever has only a password. `sent`: one is on its way.
pub fn mailed(l: &Look, then: &str, sent: bool, say: Option<&str>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("A code by mail", "Un código por correo");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            (bad(say))
            @if sent {
                p.lead { (t("A code is on its way to your email. It works for 15 minutes.", "Un código va de camino a tu correo. Sirve durante 15 minutos.")) }
                form method="post" action="/mailed" { (hidden(l, then))
                    label.field { (t("Code", "Código"))
                        input.code name="code" inputmode="numeric" maxlength="12" autocomplete="one-time-code" required; }
                    button.btn.full.main { (t("Continue", "Continuar")) }
                }
                form method="post" action="/mailed" { (hidden(l, then)) button.btn.full { (t("Send another", "Enviar otro")) } }
            } @else {
                p.lead { (t("Your password alone is not enough for this. We send a code to your confirmed email.",
                    "Para esto no basta la contraseña. Enviamos un código a tu correo confirmado.")) }
                form method="post" action="/mailed" { (hidden(l, then)) button.btn.full.main { (t("Send the code", "Enviar el código")) } }
            }
            div.end-links { a href="/me" { (t("Back", "Volver")) } }
        },
    )
}

#[derive(Debug, Clone)]
pub struct Device {
    pub id: String,
    pub label: String,
    pub since: i64,
    pub seen: i64,
    pub this: bool,
}

pub fn devices(l: &Look, all: &[Device]) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::Wide,
        t("Devices", "Dispositivos"),
        html! {
            (back(l, "/me"))
            h1 { (t("Where you are signed in", "Dónde tienes la sesión abierta")) }
            p.lead { (t("Something you do not know? End it and change your password.", "¿Algo que no conoces? Ciérralo y cambia tu contraseña.")) }
            section { h2 { (t("Browsers", "Navegadores")) " " small { (all.len()) } } ul.rows {
                @for d in all { li {
                    div.what { strong { @if d.label.is_empty() { (t("A browser", "Un navegador")) } @else { (d.label) } }
                        @if d.this { span.state { (t("this one", "este")) } }
                        span { (t("Since", "Desde")) " " (day(l, d.since)) ". " (t("Used on", "Usado el")) " " (day(l, d.seen)) "." } }
                    div.do { @if !d.this {
                        form method="post" action="/devices/end" { (hidden(l, "")) input type="hidden" name="id" value=(d.id);
                            button.link.bad { (t("End", "Cerrar")) } }
                    } }
                } }
            } }
            @if all.len() > 1 {
                form method="post" action="/devices/end-others" { (hidden(l, "")) button.link.bad { (t("End all others", "Cerrar los demás")) } }
                p { (t("App tokens go on working. A new password ends those too.", "Las claves de apps siguen funcionando. Una contraseña nueva también las termina.")) }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        let mut l = Look::default();
        assert_eq!(day(&l, 0), "1 January 1970");
        assert_eq!(day(&l, 1_709_164_800), "29 February 2024");
        assert_eq!(day(&l, 1_709_251_199 + 1), "1 March 2024");
        l.lang = Lang::Es;
        assert_eq!(day(&l, 1_798_070_400), "24 de diciembre de 2026");
        assert_eq!(day(&l, -1), "31 de diciembre de 1969");
    }
}
