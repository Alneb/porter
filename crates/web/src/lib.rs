// SPDX-License-Identifier: AGPL-3.0-or-later
//! Porter's pages (docs/UI.md): data in, HTML out. No script or style inside a page.

pub mod about;
pub mod choose;
pub mod me;
pub mod people;
pub mod sign;
pub mod tokens;

use maud::{DOCTYPE, Markup, html};

pub const STYLE: &str = include_str!("style.css");
/// A door. The picture is for phones, whose home screens do not take drawings.
pub const ICON: &str = include_str!("icon.svg");
pub const ICON_PNG: &[u8] = include_bytes!("icon.png");
pub const KEYS_JS: &str = include_str!("keys.js");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    En,
    Es,
}

impl Lang {
    pub fn code(self) -> &'static str {
        self.t("en", "es")
    }

    /// What `code` wrote down.
    pub fn from_code(code: Option<&str>) -> Self {
        if code == Some("es") { Lang::Es } else { Lang::En }
    }

    pub fn t<'a>(self, en: &'a str, es: &'a str) -> &'a str {
        match self {
            Lang::En => en,
            Lang::Es => es,
        }
    }

    /// The first of ours in `Accept-Language`; browsers list them best first.
    pub fn accepted(header: &str) -> Self {
        let first = header.split(',').find_map(|l| match l.trim().get(..2)? {
            "en" => Some(Lang::En),
            "es" => Some(Lang::Es),
            _ => None,
        });
        first.unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    Light,
    #[default]
    Auto,
    Dark,
}

impl Theme {
    pub fn code(self) -> &'static str {
        match self {
            Theme::Light => "light",
            Theme::Auto => "auto",
            Theme::Dark => "dark",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Me,
    People,
}

/// What every page needs to know.
#[derive(Debug, Clone, Default)]
pub struct Look {
    /// Porter's own address.
    pub origin: String,
    pub lang: Lang,
    pub theme: Theme,
    /// This page's own address, to come back to after choosing a language.
    pub here: String,
    /// Proves that a form came from a page of ours (docs/SECURITY.md, 17).
    pub token: String,
    pub who: Option<String>,
    pub tab: Option<Tab>,
    /// The owner sees People.
    pub owner: bool,
}

/// One question in a narrow column, or a page with rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    One,
    Wide,
}

pub fn page(l: &Look, width: Width, title: &str, body: Markup) -> Markup {
    let to = |k: &str, v: &str| format!("/look?{k}={v}&back={}", encode(&l.here));
    let word = |k: &str, v: &str, w: &str, on: bool| {
        html! { a href=(to(k, v)) aria-current=[on.then_some("true")] { (w) } }
    };
    let theme = |v: Theme, w: &str| word("theme", v.code(), w, l.theme == v);
    let lang = |v: Lang, w: &str| word("lang", v.code(), w, l.lang == v);
    let tab = |t: Tab, href: &str, w: &str| {
        html! { a href=(href) aria-current=[(l.tab == Some(t)).then_some("page")] { (w) } }
    };
    html! {
        (DOCTYPE)
        html lang=(l.lang.code()) data-theme=(l.theme.code()) {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " · porter" }
                link rel="icon" href="/icon.svg" type="image/svg+xml";
                link rel="apple-touch-icon" href="/icon.png";
                link rel="stylesheet" href="/style.css";
                script src="/keys.js" defer {}
            }
            body {
                header.top {
                    a.brand href="/" { "porter" }
                    @if let Some(who) = &l.who {
                        span.me { (who) " " a href="/accounts" { (l.lang.t("Switch", "Cambiar")) } }
                    }
                    span.words { (lang(Lang::En, "English")) (lang(Lang::Es, "Español")) }
                    span.words {
                        (theme(Theme::Light, l.lang.t("Light", "Claro")))
                        (theme(Theme::Auto, "Auto"))
                        (theme(Theme::Dark, l.lang.t("Dark", "Oscuro")))
                    }
                }
                @if l.tab.is_some() && l.owner {
                    nav.tabs aria-label="porter" {
                        (tab(Tab::Me, "/me", l.lang.t("My account", "Mi cuenta")))
                        (tab(Tab::People, "/people", l.lang.t("People", "Personas")))
                    }
                }
                main.one[width == Width::One] { (body) }
                footer { "porter" }
            }
        }
    }
}

/// For a value inside an address.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The hidden fields every form carries: its token and where to go afterwards.
fn hidden(l: &Look, rd: &str) -> Markup {
    html! {
        input type="hidden" name="token" value=(l.token);
        @if !rd.is_empty() { input type="hidden" name="rd" value=(rd); }
    }
}

fn initial(name: &str) -> String {
    name.chars().take(1).flat_map(char::to_uppercase).collect()
}

fn back_to(href: &str, label: &str) -> Markup {
    html! { p.back { a href=(href) { "‹ " (label) } } }
}

/// One button that sends an id.
fn act(l: &Look, action: &str, id: &str, label: &str, class: &str) -> Markup {
    html! { form method="post" action=(action) { (hidden(l, "")) input type="hidden" name="id" value=(id); button class=(class) { (label) } } }
}

/// A new password is typed twice.
fn again(l: &Look) -> Markup {
    html! { label.field { (l.lang.t("The same again", "Otra vez la misma"))
    input name="again" type="password" autocomplete="new-password" maxlength="1024" required; } }
}

fn bad(say: Option<&str>) -> Markup {
    html! { @if let Some(s) = say { div.say.bad role="alert" { p { (s) } } } }
}

/// Something shown once, to take along. Without scripts there is no button, and the box can still be selected.
pub(crate) fn copy(l: &Look, name: &str, value: &str) -> Markup {
    html! {
        div.copy { input readonly aria-label=(name) value=(value);
            button.btn type="button" data-copy=(l.lang.t("Copied", "Copiado")) hidden { (l.lang.t("Copy", "Copiar")) } }
    }
}

/// A form that asks for a key. `keys.js` gets the prompt, has the browser answer it and sends the
/// form as usual; without a script it says so.
fn key_form(l: &Look, action: &str, ask: &str, rd: &str, label: &str, main: bool) -> Markup {
    let rd = html! { @if !rd.is_empty() { input type="hidden" name="rd" value=(rd); } };
    key_form_with(l, action, ask, label, main, &rd)
}

/// `more`: what else the form carries.
fn key_form_with(l: &Look, action: &str, ask: &str, label: &str, main: bool, more: &Markup) -> Markup {
    html! {
        form method="post" action=(action) data-key=(ask)
            data-sorry=(l.lang.t("The key did not answer. Try again.", "La llave no respondió. Prueba otra vez."))
            data-none=(l.lang.t("This browser cannot use keys.", "Este navegador no puede usar llaves.")) {
            (hidden(l, "")) (more)
            input type="hidden" name="prompt";
            input type="hidden" name="answer";
            input type="hidden" name="keep" value="1";
            button.btn.full.main[main] { (label) }
            p.error role="alert" {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages_and_addresses() {
        assert_eq!(Lang::accepted("es-ES,es;q=0.9,en;q=0.8"), Lang::Es);
        assert_eq!(Lang::accepted("fr-CA, en;q=0.5"), Lang::En);
        assert_eq!(Lang::accepted("é"), Lang::En);
        assert_eq!(encode("/a?b=ñ&c"), "/a%3Fb%3D%C3%B1%26c");
        let l = Look {
            here: "/\"><script>".into(),
            who: Some("<b>".into()),
            ..Look::default()
        };
        let p = page(&l, Width::One, "<i>", html! {}).into_string();
        assert!(!p.contains("<b>") && !p.contains("<i>") && !p.contains("\"><script>"));
    }
}
