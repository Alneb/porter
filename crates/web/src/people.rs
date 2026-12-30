// SPDX-License-Identifier: AGPL-3.0-or-later
//! The owner's pages: people, one person, invites, and what happened lately.

use maud::{Markup, html};

use crate::me::{civil, day};
use crate::{Lang, Look, Width, act, again, back_to, bad, hidden, initial, key_form_with, page};

#[derive(Debug, Clone)]
pub struct Person {
    pub id: String,
    pub name: String,
    pub email: Option<String>,
    pub email_ok: bool,
    /// They have a key or codes.
    pub second: bool,
    /// Something of theirs opens only with one.
    pub needs_second: bool,
    /// `active`, `paused` or `waiting`.
    pub state: &'static str,
    pub until: Option<i64>,
    /// The groups they were given, not what is in those.
    pub given: Vec<String>,
    /// Of these, those where a password is enough though more would be asked.
    pub eased: Vec<String>,
    pub known_as: Option<String>,
    pub sessions: usize,
    /// Asked for by the pages, not by the configuration: may be changed here.
    pub guest: bool,
    /// Not in the configuration (any more): may be removed here.
    pub may_go: bool,
    /// One of those who manage the others.
    pub owner: bool,
}

/// One group on somebody's page: they have it, or the owner can give it.
#[derive(Debug, Clone, Default)]
pub struct Group<'a> {
    pub group: &'a str,
    /// The app, or whatever the configuration calls it.
    pub name: String,
    pub ticked: bool,
    /// From the configuration: only there it is taken away.
    pub fixed: bool,
    /// In another one that they have, so it says nothing more.
    pub inside: bool,
    /// The groups in it, as shown.
    pub holds: Vec<&'a str>,
    /// All of them, for the script.
    pub has: Vec<&'a str>,
    /// Is a password enough? None: there is nothing to choose.
    pub easy: Option<bool>,
    /// The apps it opens that ask for both factors whatever is chosen.
    pub always: Vec<String>,
}

/// Accounts somebody may have had before, in an app that is not signed in to with porter alone.
pub struct Accounts {
    pub app: String,
    pub free: Vec<String>,
}

/// One tile. What is in another ticked one is hidden and still sent, so that it is there again when the other goes.
fn tile(l: &Look, g: &Group) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let what = html! { span {
        strong { (g.group) }
        @if !g.name.is_empty() && !g.name.eq_ignore_ascii_case(g.group) { small { (g.name) } }
        @if !g.holds.is_empty() { small.holds { (t("In it:", "Dentro:")) " " (g.holds.join(", ")) } }
        @if g.fixed { small { (t("From the configuration", "De la configuración")) } }
        @else if g.easy.is_none() && !g.always.is_empty() { small { (t("Always both factors", "Siempre los dos factores")) } }
        @else if g.easy.is_none() { small { (t("Always only a password", "Siempre solo la contraseña")) } }
    } };
    html! { div.group.fixed[g.fixed].wide[g.holds.len() > 3] data-group=(g.group) data-has=(g.has.join("\n")) hidden[g.inside] {
        @if g.fixed { div.what { (what) } }
        @else { label.what { input type="checkbox" name=(format!("gives:{}", g.group)) value="1" checked[g.ticked]; (what) } }
        @if let Some(yes) = g.easy {
            @let text = t("A password is enough", "Basta la contraseña");
            label.enough { input type="checkbox" aria-label=(format!("{text}: {}", g.group)) name=(format!("one:{}", g.group)) value="1" checked[yes]; (text) }
            @if !g.always.is_empty() { div.enough.still { (t("Both factors all the same for:", "Aun así, los dos factores para:")) " " (g.always.join(", ")) } }
        }
    } }
}

/// `accounts`: those to choose from, and the chosen one.
fn groups(l: &Look, all: &[Group], accounts: Option<(&Accounts, &str)>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    html! {
        div.groups { @for g in all { (tile(l, g)) } }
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
    pub given: Vec<String>,
    pub places: u32,
    pub until: i64,
    pub eased: Vec<String>,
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

fn facts(l: &Look, given: &[String], eased: &[String], more: Markup) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    html! {
        @if given.is_empty() { span { (t("No groups.", "Sin grupos.")) } }
        @else { span.names { @for g in given { b { (g) } " " } } }
        @if !eased.is_empty() { span { (t("Only a password for:", "Solo la contraseña para:")) " " (eased.join(", ")) "." } }
        (more)
    }
}

fn about(l: &Look, p: &Person) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let more = html! {
        @if let Some(u) = p.until { span { (t("Until", "Hasta el")) " " (day(l, u - 1)) "." } }
        @if p.email.is_none() || !p.email_ok { span { (t("No confirmed email.", "Sin correo confirmado.")) } }
        @if !p.second && !p.needs_second { span { (t("No second factor, and nothing of theirs asks for one.",
            "Sin segundo factor, y nada de lo suyo lo pide.")) } }
    };
    facts(l, &p.given, &p.eased, more)
}

/// Beside the name, because something is missing: some of what they were given does not open for them.
fn no_second(l: &Look, p: &Person) -> Markup {
    html! { @if p.needs_second && !p.second { span.state.bad { (l.lang.t("no second factor", "sin segundo factor")) } } }
}

pub fn list(l: &Look, all: &[Person], invites: &[Invite], gone: &[Gone]) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let row = |p: &Person| {
        html! { li.tiled {
            span.tile aria-hidden="true" { (initial(&p.name)) }
            div.what { strong { (p.name) } (state(l, p.state)) (no_second(l, p)) (about(l, p)) }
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
            (part(t("Members", "Miembros"), of(|p| !p.guest && p.state != "waiting")))
            (part(t("Guests", "Invitados"), of(|p| p.guest && p.state != "waiting")))
            @if !invites.is_empty() { section { h2 { (t("Open invites", "Invitaciones abiertas")) " " small { (invites.len()) } } ul.rows {
                @for i in invites { li {
                    div.what { strong { (i.label) } (facts(l, &i.given, &i.eased, html! {})) span {
                        @if let Some(e) = &i.email { (t("Sent to", "Enviada a")) " " (e) ". " }
                        @else { (t("Places left:", "Plazas libres:")) " " (i.places) ". " }
                        (t("Until", "Hasta el")) " " (day(l, i.until)) "." } }
                    div.do { (act(l, "/people/invite/link", &i.id, t("New link", "Enlace nuevo"), "link"))
                        (act(l, "/people/invite/close", &i.id, t("Close", "Cerrar"), "link bad")) }
                } }
            } } }
            (removed(l, gone))
        },
    )
}

/// What the forms offer.
pub struct Offer<'a> {
    pub gives: &'a [Group<'a>],
    /// To choose from, where that is still open.
    pub accounts: Option<&'a Accounts>,
    /// The app, and the name of the account they have in it.
    pub has: Option<(String, String)>,
    pub mail: bool,
}

pub fn one(l: &Look, p: &Person, o: &Offer, until: &str, say: Option<&str>) -> Markup {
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
            @if let Some((app, name)) = &o.has { section { h2 { (t("Account in", "Cuenta en")) " " (app) }
                ul.rows { li { div.what { strong { (name) } } } } } }
            @if p.owner { section { h2 { (t("Groups", "Grupos")) } (groups(l, gives, None)) } }
            @if !p.owner && !gives.is_empty() { section { h2 { (t("Groups", "Grupos")) }
                form.form method="post" action="/people/opens" { (hidden(l, "")) input type="hidden" name="id" value=(p.id);
                    (groups(l, gives, accounts))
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
                @if p.may_go {
                    (line(t("Remove", "Eliminar"), html! { (t("Ends everything now, for good.", "Lo cierra todo ya, para siempre.")) },
                        html! { a.link.bad href=(format!("/people/remove?id={}", p.id)) { (t("Remove", "Eliminar")) } }))
                }
            } }
        },
    )
}

/// Somebody about to be removed, or removed and about to be deleted in the apps too.
pub struct Removing {
    pub id: String,
    pub name: String,
    pub archived: bool,
    /// Where it happens without the owner.
    pub apps: Vec<String>,
    /// An account in an app that was there before them.
    pub before: Option<String>,
}

pub fn sure(l: &Look, p: &Removing, say: Option<&str>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let action = if p.archived { "/people/gone" } else { "/people/remove" };
    let title = if p.archived {
        t("Delete in the apps", "Borrar en las apps")
    } else {
        t("Remove", "Eliminar")
    };
    let typed = html! {
        @if let Some(b) = &p.before { p.warn { (t("The account", "La cuenta")) " " strong { (b) } " "
            (t("existed before they came here. Deleting takes that one, with everything in it.",
                "existía antes de que llegara aquí. Si borras, se borra esa, con todo lo que tiene.")) } }
        label.field { (t("To delete, type the name:", "Para borrar, escribe el nombre:")) " " (p.name)
            input name="name" autocomplete="off" autocapitalize="none" spellcheck="false" required[p.archived]; }
    };
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) @if p.archived { ": " (p.name) } @else { " " (p.name) "?" } }
            (bad(say))
            @if !p.archived { p.lead { (t("Nothing works for them any more, what is known about them here is deleted, and nobody can take the name. This cannot be undone.",
                "Ya nada les funciona, se borra lo que se sabe aquí de esta persona y nadie puede usar el nombre. No se puede deshacer.")) } }
            form.removing method="post" action=(action) {
                (hidden(l, "")) input type="hidden" name="id" value=(p.id);
                @if p.archived {
                    p.lead { (t("What they had in the apps is locked now. Deleted, it is gone for good.",
                        "Lo que tenía en las apps está bloqueado. Si se borra, se pierde para siempre.")) }
                    (typed)
                } @else {
                    fieldset { legend { (t("What they have in the apps", "Lo que tiene en las apps")) }
                        label.pick { input type="radio" name="how" value="archive" checked;
                            span { (t("Archive", "Archivar")) small { (t("Locked, and everything is kept. It can be undone in the app.",
                                "Se bloquea y se conserva todo. Se puede deshacer en la app.")) } } }
                        label.pick.delete { input type="radio" name="how" value="delete";
                            span { (t("Delete", "Borrar")) small { (t("Gone for good.", "Se pierde para siempre.")) } } }
                    }
                    div.typed { (typed) }
                }
                p.about { @if p.apps.is_empty() { (t("No app of theirs does this by itself: do it in each one.", "Ninguna de sus apps lo hace sola: hazlo en cada una.")) }
                    @else { (t("Done by itself in:", "Se hace solo en:")) " " (p.apps.join(", ")) ". "
                        (t("In any other app, do it there.", "En cualquier otra, hazlo allí.")) } }
                button.btn.main.bad.full { (if p.archived { t("Delete for good", "Borrar para siempre") } else { t("Remove", "Eliminar") }) }
            }
            div.end-links { a href=(if p.archived { "/people".into() } else { format!("/people/one?id={}", p.id) }) { (t("Back", "Volver")) } }
        },
    )
}

/// What an app's helper said of a removed person.
pub enum End {
    Waiting,
    /// With something to know, or empty.
    Done(String),
    Failed(String),
}

pub struct Gone {
    pub id: String,
    pub name: String,
    pub deleted: bool,
    pub at: i64,
    pub apps: Vec<(String, End)>,
}

fn removed(l: &Look, all: &[Gone]) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let line = |g: &Gone, end: &End| match end {
        End::Waiting => html! { (t("waiting", "pendiente")) },
        End::Done(note) => {
            html! { @if !note.is_empty() { (t("done:", "hecho:")) " " (note) } @else if g.deleted { (t("deleted", "borrado")) } @else { (t("locked", "bloqueado")) } }
        }
        End::Failed(why) => html! { strong { (t("not done yet:", "aún no:")) } " " (why) },
    };
    html! { @if !all.is_empty() { details.removed {
        summary { (t("Removed", "Eliminados")) " " (all.len()) }
        ul.rows { @for g in all { li {
            div.what { strong { (g.name) }
                span { (if g.deleted { t("Deleted", "Borrado") } else { t("Archived", "Archivado") }) ", " (day(l, g.at)) "." }
                ul.opens { @for (app, end) in &g.apps { li { (app) ": " (line(g, end)) } } } }
            div.do { @if !g.deleted && !g.apps.is_empty() { a.link.bad href=(format!("/people/gone?id={}", g.id)) { (t("Delete in the apps", "Borrar en las apps")) } } }
        } } }
    } } }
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
    pub places: String,
    pub days: String,
    pub until: String,
    pub wait: bool,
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
                h2.part { (t("Groups", "Grupos")) }
                (groups(l, gives, accounts))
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

/// What a proof is asked for: the form that was sent, to be sent again with the proof in it.
pub struct Proving<'a> {
    /// Where the form goes.
    pub action: &'a str,
    /// What happens then, in a few words.
    pub what: &'a str,
    /// All that was filled in.
    pub filled: &'a [(String, String)],
    pub back: &'a str,
    pub code: bool,
    pub key: bool,
}

/// Before an invite, a removal or a recovery link: is it still the owner? Then it goes on by itself.
pub fn prove(l: &Look, p: &Proving, say: Option<&str>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let filled = html! { @for (name, value) in p.filled { input type="hidden" name=(name) value=(value); } };
    page(
        l,
        Width::One,
        t("Is it still you?", "¿Sigues siendo tú?"),
        html! {
            h1 { (t("Is it still you?", "¿Sigues siendo tú?")) }
            p.lead { (t("Then it goes on:", "Después sigue:")) " " strong { (p.what) } ". "
                (t("What you filled in is kept.", "Lo que has rellenado se conserva.")) }
            (bad(say))
            @if p.key { (key_form_with(l, p.action, "/again/key/ask", t("Use your key", "Usar tu llave"), true, &filled)) }
            @if p.key && p.code { div.or { (t("or", "o")) } }
            @if p.code {
                form method="post" action=(p.action) { (hidden(l, "")) (filled)
                    label.field { (t("Code from your app or YubiKey", "Código de tu app o YubiKey"))
                        input.code name="code" inputmode="numeric" maxlength="64" autocomplete="one-time-code" required; }
                    button.btn.full.main[!p.key] { (t("Continue", "Continuar")) }
                }
            }
            div.end-links { a href=(p.back) { (t("Back", "Volver")) } }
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
            p.lead { (t("By", "De")) " " (j.by) }
            (bad(say))
            form method="post" action="/join" { (hidden(l, "")) input type="hidden" name="code" value=(code);
                label.field { (t("Pick a name", "Elige un nombre")) input name="name" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="32" required value=(name);
                    small { (t("Small letters; numbers if you like. You sign in with it.", "Letras minúsculas; números si quieres. Con él entrarás.")) } }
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
/// `who`: the account that would have this address from then on.
pub fn confirm(l: &Look, action: &str, code: &str, who: &str, email: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = t("Is this your email?", "¿Es este tu correo?");
    page(
        l,
        Width::One,
        title,
        html! {
            h1 { (title) }
            p.lead { strong { (email) } " " (t("was given by the account", "lo ha dado la cuenta")) " " strong { (who) } ". "
                (t("If that is not yours, close this page: nothing changes.", "Si no es la tuya, cierra esta página: no cambia nada.")) }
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
