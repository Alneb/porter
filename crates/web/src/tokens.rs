// SPDX-License-Identifier: AGPL-3.0-or-later
//! App tokens: the list, making one, and showing it once.

use maud::{Markup, html};

use crate::me::day;
use crate::{Look, Width, act, back_to, bad, hidden, page};

#[derive(Debug, Clone)]
pub struct Token {
    pub id: String,
    pub name: String,
    pub opens: String,
    pub paths: String,
    pub read_only: bool,
    pub home_only: bool,
    pub used: Option<i64>,
    pub until: i64,
}

pub fn list(l: &Look, all: &[Token]) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let heads = [
        t("Name", "Nombre"),
        t("Opens", "Abre"),
        t("Limits", "Límites"),
        t("Last used", "Último uso"),
        t("Ends", "Caduca"),
    ];
    let limits = |k: &Token| {
        let read = k.read_only.then(|| t("read only", "solo lectura").to_string());
        let home = k.home_only.then(|| t("home only", "solo en casa").to_string());
        let paths = (!k.paths.is_empty()).then(|| k.paths.clone());
        [paths, read, home].into_iter().flatten().collect::<Vec<_>>().join(", ")
    };
    page(
        l,
        Width::Wide,
        t("App tokens", "Claves de apps"),
        html! {
            (back_to("/me", t("My account", "Mi cuenta")))
            h1 { (t("App tokens", "Claves de apps")) }
            p.lead { (t("For apps and scripts that cannot open a sign-in page. A token never reaches more than you do.",
                "Para apps y scripts que no pueden abrir una página de acceso. Una clave nunca llega más lejos que tú.")) }
            p.act { a.btn.main href="/tokens/new" { (t("Make a token", "Crear una clave")) } }
            @if !all.is_empty() { section { table { thead { tr { @for h in heads { th { (h) } } th {} } } tbody {
                @for k in all { tr {
                    td { strong { (k.name) } }
                    td data-l=(heads[1]) { (k.opens) }
                    td data-l=(heads[2]) { (limits(k)) }
                    td data-l=(heads[3]) { @match k.used { Some(at) => { (day(l, at)) } None => { (t("never", "nunca")) } } }
                    td data-l=(heads[4]) { (day(l, k.until)) }
                    td.right { (act(l, "/tokens/revoke", &k.id, t("Revoke", "Anular"), "link bad")) }
                } }
            } } } }
        },
    )
}

/// As typed so far.
#[derive(Debug)]
pub struct Making {
    pub name: String,
    pub hosts: String,
    pub paths: String,
    pub read_only: bool,
    pub home_only: bool,
    pub basic: bool,
    pub identity: bool,
    pub days: String,
}

impl Default for Making {
    fn default() -> Self {
        Making {
            name: String::new(),
            hosts: String::new(),
            paths: String::new(),
            read_only: false,
            home_only: false,
            basic: true,
            identity: false,
            days: "90".into(),
        }
    }
}

pub fn new(l: &Look, f: &Making, say: Option<&str>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let tick = |name: &str, on: bool, title: &str, help: &str| {
        html! {
            label.pick { input type="checkbox" name=(name) value="1" checked[on]; span { (title) small { (help) } } }
        }
    };
    page(
        l,
        Width::Wide,
        t("Make a token", "Crear una clave"),
        html! {
            (back_to("/tokens", t("App tokens", "Claves de apps")))
            h1 { (t("Make a token", "Crear una clave")) }
            (bad(say))
            form.form method="post" action="/tokens/new" { (hidden(l, ""))
                label.field { (t("Name", "Nombre")) input name="name" maxlength="64" required value=(f.name); small { (t("So you recognise it later.", "Para reconocerla más tarde.")) } }
                div.two {
                    label.field { (t("Sites", "Sitios")) input name="hosts" required autocapitalize="none" placeholder="files.example.org" value=(f.hosts); small { (t("Several: with spaces between them.", "Varios: separados por espacios.")) } }
                    label.field { (t("Only below this path", "Solo bajo esta ruta")) input name="paths" autocapitalize="none" placeholder="/dav/" value=(f.paths); small { (t("Empty: all.", "Vacío: todo.")) } }
                }
                fieldset { legend { (t("Limits", "Límites")) }
                    (tick("read_only", f.read_only, t("Read only", "Solo lectura"), t("It can fetch, but not change anything.", "Puede leer, pero no cambiar nada.")))
                    (tick("home_only", f.home_only, t("Only at home", "Solo en casa"), t("Refused from any other network.", "Rechazada desde cualquier otra red.")))
                    (tick("basic", f.basic, t("As a password", "Como contraseña"), t("For apps that ask for a name and a password.", "Para apps que piden nombre y contraseña.")))
                    (tick("identity", f.identity, t("Tell the app it is you", "Decir a la app que eres tú"), t("Some apps then sign you in.", "Algunas apps entran entonces con tu cuenta."))) }
                label.field { (t("Ends after", "Caduca en")) select name="days" {
                    @for (d, en, es) in [("90", "90 days", "90 días"), ("30", "30 days", "30 días"), ("365", "a year", "un año"), ("7", "a week", "una semana")] { option value=(d) selected[f.days == d] { (t(en, es)) } }
                } }
                button.btn.main { (t("Make it", "Crear")) }
            }
        },
    )
}

pub fn made(l: &Look, name: &str, token: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    page(
        l,
        Width::Wide,
        t("Your token", "Tu clave"),
        html! {
            h1 { (name) }
            div.say { p { strong { (t("Copy it now.", "Cópiala ahora.")) } " " (t("It is not shown again.", "No se vuelve a mostrar.")) } }
            div.form {
                (crate::copy(l, t("Token", "Clave"), token))
                p.muted { (t("In an app that asks for a name and a password: the name is", "En una app que pide nombre y contraseña: el nombre es")) " "
                    span.mono { "token" } (t(", and the password is this.", " y la contraseña es esta.")) }
                a.btn href="/tokens" { (t("Done", "Hecho")) }
            }
        },
    )
}
