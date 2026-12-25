// SPDX-License-Identifier: AGPL-3.0-or-later
//! The owner's pages: people, one person, invites, and what happened lately.

use maud::{Markup, html};

use crate::me::{civil, day};
use crate::{Lang, Look, Width, act, again, back_to, bad, hidden, initial, page};

#[derive(Debug, Clone)]
pub struct Person {
    pub id: String,
    pub name: String,
    pub email: Option<String>,
    pub email_ok: bool,
    /// `active`, `paused` or `waiting`.
    pub state: &'static str,
    pub until: Option<i64>,
    /// Names of what they may open.
    pub opens: Vec<String>,
    /// One factor is enough for those.
    pub one_ok: bool,
    pub known_as: Option<String>,
    /// Groups the pages do not give: the configuration did.
    pub set: Vec<String>,
    pub sessions: usize,
    /// Asked for by the pages, not by the configuration: may be changed here.
    pub guest: bool,
    /// One of those who manage the others.
    pub owner: bool,
}

/// Something the owner can tick.
#[derive(Debug, Clone, Copy)]
pub struct Give<'a> {
    pub group: &'a str,
    pub name: &'a str,
    pub about: &'a str,
}

/// Accounts somebody may have had before, in an app that is not signed in to with porter alone.
pub struct Accounts {
    pub app: String,
    pub free: Vec<String>,
}

/// `accounts`: those to choose from, and the chosen one.
fn boxes(
    l: &Look,
    titled: bool,
    gives: &[Give],
    has: &[String],
    one_ok: bool,
    accounts: Option<(&Accounts, &str)>,
) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    html! {
        fieldset { @if titled { legend { (t("May open", "Podrá abrir")) } } @for g in gives {
            label.pick { input type="checkbox" name=(format!("gives:{}", g.group)) value="1" checked[has.iter().any(|h| h == g.group)];
                span { (g.name) @if !g.about.is_empty() { small { (g.about) } } } }
        } }
        label.pick { input type="checkbox" name="one_ok" value="1" checked[one_ok];
            span { (t("A password is enough", "Basta la contraseña"))
                small { (t("Unticked, these apps also ask for a code or key where the configuration says so.",
                    "Sin marcar, estas apps piden además un código o una llave donde lo diga la configuración.")) } } }
        @if let Some((all, chosen)) = accounts {
            label.field { (t("Their account in", "Su cuenta en")) " " (all.app) select name="known_as" {
                    option value="" { (t("A new one", "Una nueva")) }
                    @for a in &all.free { option value=(a) selected[a == chosen] { (a) } } }
                small { (t("One they had before keeps what they watched. It is linked once their account here exists: then it sees only what is ticked, and its old password stops working.",
                    "Una que ya tenían conserva lo que han visto. Se enlaza cuando exista su cuenta aquí: entonces verá solo lo marcado, y su contraseña anterior dejará de servir.")) } }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Invite {
    pub id: String,
    pub label: String,
    pub email: Option<String>,
    pub opens: Vec<String>,
    pub places: u32,
    pub until: i64,
}

fn back(l: &Look) -> Markup {
    back_to("/people", l.lang.t("People", "Personas"))
}

fn state(l: &Look, s: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let (word, bad) = match s {
        "active" => return html! {},
        "paused" => (t("paused", "en pausa"), true),
        _ => (t("waiting", "en espera"), false),
    };
    html! { span.state.bad[bad] { (word) } }
}

fn about(l: &Look, p: &Person) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    html! {
        @if !p.set.is_empty() { (t("Groups:", "Grupos:")) " " (p.set.join(", ")) ". " }
        @if !p.opens.is_empty() { (p.opens.join(", ")) "." } @else if p.set.is_empty() { (t("Opens nothing.", "No abre nada.")) }
        @if let Some(u) = p.until { " " (t("Until", "Hasta el")) " " (day(l, u - 1)) "." }
    }
}

pub fn list(l: &Look, all: &[Person], invites: &[Invite]) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let row = |p: &Person| {
        html! { li.tiled {
            span.tile aria-hidden="true" { (initial(&p.name)) }
            div.what { strong { (p.name) } (state(l, p.state)) span { (about(l, p)) } }
            div.do {
                @if p.state == "waiting" {
                    (act(l, "/people/remove", &p.id, t("Refuse", "Rechazar"), "link bad"))
                    (act(l, "/people/let-in", &p.id, t("Let in", "Admitir"), "btn main"))
                } @else { a.link href=(format!("/people/one?id={}", p.id)) { (t("Open", "Abrir")) } }
            }
        } }
    };
    let part = |title: &str, some: Vec<&Person>| {
        html! { @if !some.is_empty() {
            section { h2 { (title) " " small { (some.len()) } } ul.rows { @for p in some { (row(p)) } } }
        } }
    };
    let of = |f: fn(&Person) -> bool| all.iter().filter(|p| f(p)).collect::<Vec<_>>();
    page(
        l,
        Width::Wide,
        t("People", "Personas"),
        html! {
            h1 { (t("People", "Personas")) }
            p.act { a.btn.main href="/people/invite" { (t("Invite someone", "Invitar a alguien")) } " "
                a.link href="/people/log" { (t("What happened lately", "Qué ha pasado últimamente")) } }
            (part(t("Waiting", "En espera"), of(|p| p.state == "waiting")))
            (part(t("Friends", "Amigos"), of(|p| p.guest && p.state != "waiting")))
            @if !invites.is_empty() { section { h2 { (t("Open invites", "Invitaciones abiertas")) " " small { (invites.len()) } } ul.rows {
                @for i in invites { li {
                    div.what { strong { (i.label) } span { (i.opens.join(", ")) ". "
                        @if let Some(e) = &i.email { (t("Sent to", "Enviada a")) " " (e) ". " }
                        @else { (t("Places left:", "Plazas libres:")) " " (i.places) ". " }
                        (t("Until", "Hasta el")) " " (day(l, i.until)) "." } }
                    div.do { (act(l, "/people/invite/link", &i.id, t("New link", "Enlace nuevo"), "link"))
                        (act(l, "/people/invite/close", &i.id, t("Close", "Cerrar"), "link bad")) }
                } }
            } } }
            (part(t("Members", "Miembros"), of(|p| !p.guest && p.state != "waiting")))
        },
    )
}

/// `gives`: group and name of everything the pages may give.
/// What the forms offer.
pub struct Offer<'a> {
    pub gives: &'a [Give<'a>],
    pub accounts: Option<&'a Accounts>,
    pub mail: bool,
}

pub fn one(l: &Look, p: &Person, has: &[String], o: &Offer, until: &str, say: Option<&str>) -> Markup {
    let (gives, mail) = (o.gives, o.mail);
    let accounts = o.accounts.map(|a| (a, p.known_as.as_deref().unwrap_or_default()));
    let t = |en, es| l.lang.t(en, es);
    let line = |title: &str, text: Markup, button: Markup| {
        html! {
            li { div.what { strong { (title) } span { (text) } } div.do { (button) } }
        }
    };
    page(
        l,
        Width::Wide,
        &p.name,
        html! {
            (back(l))
            h1 { (p.name) } p.lead { @match &p.email {
                Some(e) => { (e) @if !p.email_ok { " (" (t("not confirmed", "sin confirmar")) ")" } }
                None => { (t("No email", "Sin correo")) }
            } }
                (bad(say))
            @if !p.set.is_empty() { section { h2 { (t("Groups", "Grupos")) }
                p.about { (t("Set in the server's configuration, so not changed here.", "Puestos en la configuración del servidor: no se cambian aquí.")) }
                ul.rows { @for g in &p.set { li { div.what { strong { (g) } } } } }
            } }
            @if !p.owner && !gives.is_empty() { section { h2 { @if p.set.is_empty() { (t("May open", "Puede abrir")) } @else { (t("May also open", "También puede abrir")) } }
                form.form method="post" action="/people/opens" { (hidden(l, "")) input type="hidden" name="id" value=(p.id);
                    (boxes(l, false, gives, has, p.one_ok, accounts))
                    @if p.guest { label.field { (t("Until", "Hasta")) input type="date" name="until" value=(until);
                        small { (t("Empty: no end.", "Vacío: sin fin.")) } } }
                    button.btn.main { (t("Save", "Guardar")) }
                }
            } }
            p.act { a.link href=(format!("/people/about?id={}", p.id)) { (t("Name, email and other details", "Nombre, correo y otros datos")) } }
            section { h2 { (t("Signing in", "Acceso")) } ul.rows {
                @if p.owner { li { div.what { span { (t("A lost password or key of an owner's account: with \"I forgot my password\", or on the server.",
                        "Una contraseña o llave perdida de una cuenta de administración: con «He olvidado mi contraseña», o en el servidor.")) } } } }
                    @else if p.state == "active" {
                    (line(t("Password", "Contraseña"),
                    html! { @if mail && p.email_ok { (t("The link goes to their email.", "El enlace va a su correo.")) }
                        @else { (t("You get the link and send it yourself.", "Recibes el enlace y lo envías tú.")) } },
                    act(l, "/people/new-password", &p.id, t("Make a link for a new one", "Crear enlace para otra"), "btn")))
                (line(t("Lost phone or key", "Teléfono o llave perdidos"),
                    html! { (t("A link that removes their second factor. They still need the password.", "Un enlace que quita su segundo factor. Siguen necesitando la contraseña.")) },
                    act(l, "/people/lost-key", &p.id, t("Make a recovery link", "Crear enlace de recuperación"), "btn")))
                    }
                (line(t("Signed in now", "Con sesión ahora"), html! { (t("Browsers and apps:", "Navegadores y apps:")) " " (p.sessions) ". " (t("Ending them also ends app tokens.", "Al cerrarlas terminan también las claves de apps.")) },
                    act(l, "/people/sign-out", &p.id, t("End all", "Cerrar todas"), "link bad")))
            } }
            section { h2 { (t("Stop", "Detener")) } ul.rows {
                @if p.state == "paused" {
                    (line(t("Paused", "En pausa"), html! { (t("Nothing works for them until you let them back in.", "Nada les funciona hasta que vuelvas a admitirles.")) },
                        act(l, "/people/resume", &p.id, t("Let back in", "Volver a admitir"), "btn main")))
                } @else {
                    (line(t("Pause", "Poner en pausa"), html! { (t("Ends every session now. Nothing is deleted.", "Cierra ya todas las sesiones. No se borra nada.")) },
                        act(l, "/people/pause", &p.id, t("Pause", "Pausar"), "btn")))
                }
                @if p.guest {
                    (line(t("Remove", "Eliminar"), html! { (t("Ends everything now, for good.", "Lo cierra todo ya, para siempre.")) },
                        html! { a.link.bad href=(format!("/people/remove?id={}", p.id)) { (t("Remove", "Eliminar")) } }))
                }
            } }
        },
    )
}

pub fn sure(l: &Look, p: &Person) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::One,
        t("Remove", "Eliminar"),
        html! {
            h1 { (t("Remove", "Eliminar")) " " (p.name) "?" }
            p.lead { (t("Nothing works for them any more, what is known about them is deleted, and nobody can take the name. What they have inside the apps stays there: delete it in each app. This cannot be undone.",
                "Ya nada les funciona, se borra lo que se sabe de esta persona y nadie puede usar el nombre. Lo que tenga dentro de las apps sigue ahí: bórralo en cada app. No se puede deshacer.")) }
            (act(l, "/people/remove", &p.id, t("Remove for good", "Eliminar para siempre"), "btn main full"))
            div.end-links { a href=(format!("/people/one?id={}", p.id)) { (t("Back", "Volver")) } }
        },
    )
}

pub fn iso(at: i64) -> String {
    let (y, m, d) = civil(at);
    format!("{y:04}-{m:02}-{d:02}")
}

/// As typed so far.
#[derive(Debug, Default)]
pub struct Inviting {
    pub name: String,
    pub email: String,
    pub gives: Vec<String>,
    pub places: String,
    pub days: String,
    pub until: String,
    pub wait: bool,
    pub one_ok: bool,
    pub known_as: String,
}

pub fn invite(l: &Look, o: &Offer, f: &Inviting, say: Option<&str>) -> Markup {
    let (gives, mail) = (o.gives, o.mail);
    let accounts = o.accounts.map(|a| (a, &f.known_as[..]));
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::Wide,
        t("Invite someone", "Invitar a alguien"),
        html! {
            (back(l))
            h1 { (t("Invite someone", "Invitar a alguien")) }
            (bad(say))
            form.form method="post" action="/people/invite" { (hidden(l, ""))
                label.field { (t("Name of the invite", "Nombre de la invitación")) input name="name" maxlength="60" required value=(f.name);
                    small { (t("Only you see it.", "Solo lo ves tú.")) } }
                @if mail { label.field { (t("Their email", "Su correo")) input name="email" type="email" maxlength="254" placeholder=(t("optional", "opcional")) value=(f.email);
                    small { (t("Porter sends the link, and the email is tied to their account. Empty: you send the link yourself, and they may add an email.",
                        "Porter envía el enlace y el correo queda unido a su cuenta. Vacío: envías tú el enlace, y pueden añadir un correo.")) } } }
                (boxes(l, true, gives, &f.gives, f.one_ok, accounts))
                div.two {
                    label.field { (t("For how many people", "Para cuántas personas")) input name="places" type="number" min="1" max="100" value=(if f.places.is_empty() { "1" } else { &f.places }); }
                    label.field { (t("The link works for", "El enlace sirve durante")) select name="days" {
                        @for (d, en, es) in [("7", "a week", "una semana"), ("30", "a month", "un mes"), ("1", "a day", "un día")] { option value=(d) selected[f.days == d] { (t(en, es)) } }
                    } }
                    label.field { (t("Their access ends", "Su acceso termina")) input type="date" name="until" value=(f.until); small { (t("Empty: no end.", "Vacío: sin fin.")) } }
                }
                label.check { input type="checkbox" name="wait" value="1" checked[f.wait]; (t("Wait for my yes before they get in", "Esperar mi visto bueno antes de dejar entrar")) }
                button.btn.main { (t("Make the link", "Crear el enlace")) }
            }
        },
    )
}

/// A link shown once: an invite's, or one for a new password.
pub fn link(l: &Look, title: &str, link: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            div.say { p { strong { (t("Copy it now.", "Cópialo ahora.")) } " " (t("It is not shown again. Whoever has it can use it.", "No se vuelve a mostrar. Quien lo tenga puede usarlo.")) } }
            (crate::copy(l, t("Link", "Enlace"), link))
            a.btn.main.full href="/people" { (t("Done", "Hecho")) }
        },
    )
}

#[derive(Debug, Clone)]
pub struct Line {
    pub at: i64,
    pub who: String,
    pub what: String,
    pub place: String,
}

/// Which lines, and the first one not shown any more.
#[derive(Debug)]
pub struct Filter<'a> {
    pub kind: &'a str,
    pub who: &'a str,
    /// Ids and names.
    pub people: &'a [(String, String)],
    pub older: Option<i64>,
}

fn clock(at: i64) -> String {
    format!("{:02}:{:02}", at.rem_euclid(86400) / 3600, at.rem_euclid(3600) / 60)
}

/// The log's own words are English: they are for searching as much as for reading.
pub fn log(l: &Look, lines: &[Line], f: &Filter) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let (when, who, what, from) = (
        t("When", "Cuándo"),
        t("Who", "Quién"),
        t("What", "Qué"),
        t("From", "Desde"),
    );
    let kinds = [
        ("", t("Everything", "Todo")),
        ("signin", t("Signing in and out", "Entradas y salidas")),
        ("refused", t("Refused", "Rechazos")),
        ("ways", t("Passwords, keys, links", "Contraseñas, llaves, enlaces")),
        ("people", t("People and invites", "Personas e invitaciones")),
        ("apps", t("Apps", "Apps")),
    ];
    page(
        l,
        Width::Wide,
        t("Lately", "Últimamente"),
        html! {
            (back(l))
            h1 { (t("What happened lately", "Qué ha pasado últimamente")) }
            p.lead { (t("Kept for 90 days.", "Se guarda 90 días.")) }
            form.filter method="get" action="/people/log" {
                label.field { (what) select name="kind" { @for (k, w) in kinds { option value=(k) selected[k == f.kind] { (w) } } } }
                label.field { (who) select name="id" { option value="" { (t("Everybody", "Todo el mundo")) }
                    @for (id, name) in f.people { option value=(id) selected[id == f.who] { (name) } } } }
                button.btn { (t("Show", "Mostrar")) }
            }
            @if lines.is_empty() { p.muted { (t("Nothing.", "Nada.")) } } @else {
                table { thead { tr { th { (when) } th { (who) } th { (what) } th { (from) } } } tbody {
                    @for x in lines { tr {
                        td { span.num { (iso(x.at)) " " (clock(x.at)) " UTC" } }
                        td data-l=(who) { (x.who) } td data-l=(what) { (x.what) } td data-l=(from) { (x.place) }
                    } }
                } }
            }
            @if let Some(id) = f.older { p.act.after { a.btn href=(format!("/people/log?kind={}&id={}&before={id}", f.kind, f.who)) { (t("Older", "Anteriores")) } } }
        },
    )
}

/// What an invited person sees.
#[derive(Debug, Clone)]
pub struct Join {
    pub by: String,
    pub opens: Vec<String>,
    /// Sent there, so shown and fixed.
    pub email: Option<String>,
}

pub fn join(l: &Look, code: &str, j: &Join, name: &str, typed: &str, say: Option<&str>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let contact = match l.lang {
        Lang::En => format!("So {} can contact you more easily.", j.by),
        Lang::Es => format!("Para que {} pueda contactar contigo más fácilmente.", j.by),
    };
    page(
        l,
        Width::One,
        t("You are invited", "Tienes una invitación"),
        html! {
            h1 { (t("You are invited", "Tienes una invitación")) }
            p.lead { (t("By", "De")) " " (j.by) ": " strong { (j.opens.join(", ")) } }
            (bad(say))
            form method="post" action="/join" { (hidden(l, "")) input type="hidden" name="code" value=(code);
                label.field { (t("Pick a name", "Elige un nombre")) input name="name" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="32" required value=(name);
                    small { (t("Small letters and numbers. You sign in with it.", "Letras minúsculas y números. Con él entrarás.")) } }
                label.field { (t("Pick a password", "Elige una contraseña")) input name="password" type="password" autocomplete="new-password" maxlength="1024" required;
                    small { (t("At least 10 characters. A few unrelated words work well.", "Al menos 10 caracteres. Unas cuantas palabras sin relación van bien.")) } }
                (again(l))
                @match &j.email {
                    Some(e) => label.field { (t("Your email", "Tu correo")) input type="email" readonly value=(e);
                        small { (t("The invite was sent here, so it belongs to your account.", "La invitación llegó aquí, así que queda unido a tu cuenta.")) } },
                    None => label.field { (t("Your email (optional)", "Tu correo (opcional)")) input name="email" type="email" autocomplete="email" maxlength="254" value=(typed);
                        small { (contact) } },
                }
                button.btn.main.full { (t("Make my account", "Crear mi cuenta")) }
            }
        },
    )
}

/// "I forgot my password". The answer is the same whoever asks.
pub fn forgot(l: &Look, sent: bool, say: Option<&str>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Forgotten password", "Contraseña olvidada");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            (bad(say))
            @if sent { p.lead { (t("If there is an account with a confirmed email, a link is on its way there. Otherwise ask whoever invited you.",
                "Si hay una cuenta con un correo confirmado, un enlace va de camino. Si no, pide ayuda a quien te invitó.")) } }
            @else { form method="post" action="/forgot" { (hidden(l, ""))
                label.field { (t("Name or email", "Nombre o correo")) input name="name" autocomplete="username" autocapitalize="none" maxlength="254" required; }
                button.btn.main.full { (t("Send me a link", "Enviarme un enlace")) }
            } }
            div.end-links { a href="/signin" { (t("Sign in", "Entrar")) } }
        },
    )
}

pub fn reset(l: &Look, code: &str, say: Option<&str>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("New password", "Contraseña nueva");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            (bad(say))
            form method="post" action="/reset" { (hidden(l, "")) input type="hidden" name="code" value=(code);
                label.field { (title) input name="password" type="password" autocomplete="new-password" maxlength="1024" required;
                    small { (t("At least 10 characters.", "Al menos 10 caracteres.")) } }
                (again(l))
                button.btn.main.full { (t("Save", "Guardar")) }
            }
        },
    )
}

/// Shown to somebody who has given the password but cannot give the second proof.
pub fn lost(l: &Look, sent: bool) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Lost phone or key", "Teléfono o llave perdidos");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            @if sent { p.lead { (t("If your email is confirmed and you have not reset your password this week, a link is on its way. Otherwise ask whoever runs this server for one.",
                "Si tu correo está confirmado y no has restablecido la contraseña esta semana, un enlace va de camino. Si no, pídeselo a quien administra este servidor.")) } }
            @else {
                p.lead { (t("We send a link to your email. It removes the lost phone or key, and you set up a new one.",
                    "Enviamos un enlace a tu correo. Quita el teléfono o la llave perdidos, y configuras otro.")) }
                form method="post" action="/lost" { (hidden(l, "")) button.btn.main.full { (t("Send me a link", "Enviarme un enlace")) } }
            }
            div.end-links { a href="/signin" { (t("Sign in", "Entrar")) } }
        },
    )
}

pub fn recover(l: &Look, code: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Lost phone or key", "Teléfono o llave perdidos");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            p.lead { (t("This removes every key and code from your account and signs you out everywhere. Your password stays.",
                "Esto quita todas las llaves y códigos de tu cuenta y cierra todas tus sesiones. Tu contraseña no cambia.")) }
            form method="post" action="/recover" { (hidden(l, "")) input type="hidden" name="code" value=(code);
                button.btn.main.full { (t("Remove them", "Quitarlos")) } }
        },
    )
}

/// Opening a link changes nothing: mail scanners open them too. The button does.
pub fn confirm(l: &Look, action: &str, code: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Is this your email?", "¿Es este tu correo?");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            form method="post" action=(action) { (hidden(l, "")) input type="hidden" name="code" value=(code);
                button.btn.main.full { (t("Yes, it is mine", "Sí, es mío")) } }
        },
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn iso_dates() {
        assert_eq!(super::iso(1_798_070_400), "2026-12-24");
        assert_eq!(super::iso(1_709_164_800), "2024-02-29");
    }
}
