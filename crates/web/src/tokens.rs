// SPDX-License-Identifier: AGPL-3.0-or-later
//! App tokens: the list, making one, and showing it once.

use maud::{Markup, html};

use crate::me::day;
use crate::{Lang, Look, Width, act, back_to, bad, encode, hidden, page};

/// The header a token comes in. nginx has to look for the same one (docs/CONFIG.md).
pub const HEADER: &str = "X-Latchkey-Token";
/// The name that goes with a token where the token is the password.
pub const NAME: &str = "token";
/// Stands for a token on a page that is not showing a new one.
const LATER: &str = "lk_…";

#[derive(Debug, Clone)]
pub struct Token {
    pub id: String,
    pub name: String,
    pub opens: String,
    pub paths: String,
    pub read_only: bool,
    pub home_only: bool,
    /// Works as a password too, not only in the header.
    pub basic: bool,
    pub used: Option<i64>,
    pub until: i64,
    pub ends: Ends,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ends {
    Later,
    /// Its person has been told, or will be.
    Soon,
    /// It opens nothing, but can be renewed.
    Already,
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
        let header = (!k.basic).then(|| t("header only", "solo cabecera").to_string());
        let paths = (!k.paths.is_empty()).then(|| k.paths.clone());
        [paths, read, home, header]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ")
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
                    td.soon[k.ends != Ends::Later] data-l=(heads[4]) { (day(l, k.until)) @if k.ends == Ends::Already { ", " (t("ended", "caducada")) } }
                    td.right { a.link href=(renew_at(&k.id)) { (t("Renew", "Renovar")) } (act(l, "/tokens/revoke", &k.id, t("Revoke", "Anular"), "link bad")) }
                } }
            } } } }
            @if all.iter().any(|k| k.ends == Ends::Already) {
                p.muted { (t("An ended token opens nothing. It can be renewed for 30 days, then it is deleted.",
                    "Una clave caducada no abre nada. Se puede renovar durante 30 días; después se borra.")) }
            }
            details.how { summary { (t("How to use a token", "Cómo usar una clave")) }
                p { (t("A token is shown only once, when it is made: here", "Una clave solo se muestra una vez, al crearla: aquí")) " "
                    span.mono { (LATER) } " " (t("stands for yours. If you no longer have it, make another one and revoke the old one. One marked “header only” works only in a header.",
                        "ocupa el lugar de la tuya. Si ya no la tienes, crea otra y anula la antigua. Una marcada «solo cabecera» solo sirve en una cabecera.")) }
                (how(l, &Making::default(), LATER))
            }
        },
    )
}

/// How long one may last, the usual first.
fn lasting(l: &Look, label: &str, days: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    html! {
        label.field { (label) select name="days" {
            @for (d, en, es) in [("90", "90 days", "90 días"), ("30", "30 days", "30 días"), ("365", "a year", "un año"), ("7", "a week", "una semana")] { option value=(d) selected[days == d] { (t(en, es)) } }
        } }
    }
}

/// The page that renews this one.
pub fn renew_at(id: &str) -> String {
    format!("/tokens/renew?id={}", encode(id))
}

pub fn renew(l: &Look, k: &Token, days: &str, say: Option<&str>) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let title = match l.lang {
        Lang::En => format!("Renew “{}”", k.name),
        Lang::Es => format!("Renovar «{}»", k.name),
    };
    let ends = if k.ends == Ends::Already {
        t("It ended on", "Caducó el")
    } else {
        t("It ends on", "Caduca el")
    };
    page(
        l,
        Width::Wide,
        &title,
        html! {
            (back_to("/tokens", t("App tokens", "Claves de apps")))
            h1 { (title) }
            (bad(say))
            p { (ends) " " (day(l, k.until)) ". " (t("The token itself stays the same: nothing has to be changed in the app.",
                "La clave sigue siendo la misma: no hay que cambiar nada en la app.")) }
            form.form method="post" action="/tokens/renew" { (hidden(l, ""))
                input type="hidden" name="id" value=(k.id);
                (lasting(l, t("From today, it lasts", "Desde hoy, dura"), days))
                button.btn.main { (t("Renew it", "Renovar")) }
            }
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
                    (tick("basic", f.basic, t("As a password", "Como contraseña"), t("For apps that ask for a name and a password. Without this, only a header works.", "Para apps que piden nombre y contraseña. Sin esto, solo sirve en una cabecera.")))
                    (tick("identity", f.identity, t("Tell the app it is you", "Decir a la app que eres tú"), t("Some apps then sign you in.", "Algunas apps entran entonces con tu cuenta."))) }
                (lasting(l, t("Ends after", "Caduca en"), &f.days))
                button.btn.main { (t("Make it", "Crear")) }
            }
        },
    )
}

/// What the pages tell people to type. The tests send these same lines to the check.
#[derive(Debug)]
pub struct Ways {
    /// The whole header, name and value.
    pub header: String,
    pub curl_header: String,
    pub curl_password: String,
    pub address: String,
}

/// Nothing in them needs more than these quotes: a token and a host are plain letters, and the path is encoded.
pub fn ways(host: &str, path: &str, token: &str) -> Ways {
    let at = format!("{host}{}", encode(path));
    Ways {
        header: format!("{HEADER}: {token}"),
        curl_header: format!("curl -H '{HEADER}: {token}' 'https://{at}'"),
        curl_password: format!("curl -u '{NAME}:{token}' 'https://{at}'"),
        address: format!("https://{NAME}:{token}@{at}"),
    }
}

/// A site for the examples, and what in it has to be replaced, if no real one is known.
fn site(l: &Look, hosts: &str) -> (String, Option<String>) {
    let mut all = hosts.split_whitespace();
    let word = l.lang.t("SITE", "SITIO");
    let Some(first) = all.clone().next() else {
        let whole = format!("{word}.example.org");
        return (whole.clone(), Some(whole));
    };
    match all.find(|h| !h.starts_with("*.")) {
        Some(real) => (real.to_ascii_lowercase(), None),
        None => (first.to_ascii_lowercase().replacen('*', word, 1), Some(word.into())),
    }
}

/// Every way to use a token that porter's check takes, with examples.
fn how(l: &Look, f: &Making, token: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let (host, replace) = site(l, &f.hosts);
    let w = ways(&host, f.paths.split_whitespace().next().unwrap_or("/"), token);
    let example = t("Example with curl", "Ejemplo con curl");
    html! {
        @if let Some(word) = replace {
            p { (t("In the examples, put your site in place of", "En los ejemplos, pon tu sitio en lugar de")) " " span.mono { (word) } "." }
        }
        h3 { (t("In a header", "En una cabecera")) }
        p { (t("The best way, for scripts and for apps with a field for headers of your own (“custom headers”). The app’s own sign-in still works beside it.",
            "La mejor forma, para scripts y para apps con un campo para cabeceras propias («custom headers»). El acceso propio de la app sigue funcionando a la vez.")) }
        p { (t("Header name:", "Nombre de la cabecera:")) " " span.mono { (HEADER) } ". "
            (t("Value: the token. A field for a “Bearer” token does not work.", "Valor: la clave. Un campo para una clave «Bearer» no sirve.")) }
        (crate::copy(l, t("Header", "Cabecera"), &w.header))
        (crate::copy(l, example, &w.curl_header))
        p.muted { (t("A command typed in a terminal stays in its history, with the token.", "Una orden escrita en una terminal queda en su historial, con la clave.")) }
        @if f.basic {
            h3 { (t("As a name and a password", "Como nombre y contraseña")) }
            p { (t("For apps with fields for a name and a password for the server (“HTTP” or “Basic”), as many for files, calendars or feeds have. Not for the sign-in screen of the site itself.",
                "Para apps con campos de nombre y contraseña del servidor («HTTP» o «Basic»), como muchas de archivos, calendarios o noticias. No para la pantalla de acceso del propio sitio.")) }
            p { (t("Name:", "Nombre:")) " " span.mono { (NAME) } (t(", this very word and not your own name. Password: the whole token, with its", ", esta misma palabra y no tu nombre. Contraseña: la clave entera, con su")) " "
                span.mono { "lk_" } "." }
            (crate::copy(l, example, &w.curl_password))
            p.muted { (t("This stays in the history too. With only", "También queda en el historial. Con solo")) " " span.mono { "-u " (NAME) } (t(", curl asks for the token instead.", ", curl te pide la clave.")) }
            p { (t("An app that already sends a password or key of its own in the “Authorization” header cannot send this as well: use the header above.",
                "Una app que ya envía una contraseña o clave propia en la cabecera «Authorization» no puede enviar también esta: usa la cabecera de arriba.")) }
            h3 { (t("Inside the address", "Dentro de la dirección")) }
            p { (t("For programs that only take an address. It is the same name and password, written into it. A browser shows the sign-in page instead.",
                "Para programas que solo aceptan una dirección. Son el mismo nombre y contraseña, escritos en ella. Un navegador muestra en cambio la página de acceso.")) }
            (crate::copy(l, t("Address", "Dirección"), &w.address))
            p.muted { (t("Addresses end up in histories and logs, and the token with them. Use this only if nothing else works.",
                "Las direcciones acaban en historiales y registros, y la clave con ellas. Úsalo solo si no hay otra forma.")) }
        } @else {
            p { (t("This token does not work as a password: “As a password” was not ticked.", "Esta clave no sirve como contraseña: no se marcó «Como contraseña».")) }
        }
        h3 { (t("If it does not get in", "Si no entra")) }
        p { (t("If the sign-in page comes back, the app did not send the token with its request, or that site does not take tokens. “401” means a wrong or ended token, or a header-only one used as a password. “403” means something outside its limits.",
            "Si aparece la página de acceso, la app no envió la clave con su petición, o ese sitio no acepta claves. «401» es una clave equivocada o caducada, o una de solo cabecera usada como contraseña. «403» es algo fuera de sus límites.")) }
    }
}

pub fn made(l: &Look, f: &Making, token: &str) -> Markup {
    let t = |en, es| l.lang.t(en, es);
    let list = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(", ");
    page(
        l,
        Width::Wide,
        t("Your token", "Tu clave"),
        html! {
            h1 { (f.name) }
            div.say { p { strong { (t("Copy it now.", "Cópiala ahora.")) } " " (t("It is not shown again.", "No se vuelve a mostrar.")) } }
            div.form { (crate::copy(l, t("Token", "Clave"), token)) }
            section.how {
                h2 { (t("How to use it", "Cómo usarla")) }
                p { (t("It opens only", "Solo abre")) " " (list(&f.hosts))
                    @if !list(&f.paths).is_empty() { (t(", below", ", bajo")) " " (list(&f.paths)) } "."
                    @if f.read_only { " " (t("It can read, but not change or upload anything.", "Puede leer, pero no cambiar ni subir nada.")) }
                    @if f.home_only { " " (t("It works only from the home network.", "Solo funciona desde la red de casa.")) }
                    " " (t("It ends after", "Caduca a los")) " " (f.days) " " (t("days, or before if you revoke it or change your password.",
                        "días, o antes si la anulas o cambias tu contraseña.")) }
                (how(l, f, token))
            }
            a.btn href="/tokens" { (t("Done", "Hecho")) }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Lang;

    #[test]
    fn examples_name_a_real_site_or_say_what_to_replace() {
        let making = |hosts: &str| Making {
            name: "Phone".into(),
            hosts: hosts.into(),
            paths: "/música/ /dav/".into(),
            ..Making::default()
        };
        let l = Look::default();
        let p = made(&l, &making("*.example.org Files.example.org"), "lk_x").into_string();
        assert!(p.contains("https://token:lk_x@files.example.org/m%C3%BAsica/") && !p.contains("SITE"));
        let l = Look {
            lang: Lang::Es,
            ..Look::default()
        };
        let p = made(&l, &making("*.example.org"), "lk_x").into_string();
        assert!(p.contains("https://token:lk_x@SITIO.example.org/") && p.contains("en lugar de"));
    }

    #[test]
    fn the_list_says_how_without_a_token() {
        for lang in [Lang::En, Lang::Es] {
            let l = Look {
                lang,
                ..Look::default()
            };
            let p = list(&l, &[]).into_string();
            let w = ways(&site(&l, "").0, "/", LATER);
            for line in [&w.header, &w.curl_header, &w.curl_password, &w.address] {
                assert!(p.contains(line.as_str()), "{line}");
            }
        }
    }
}
