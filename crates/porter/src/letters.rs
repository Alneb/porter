// SPDX-License-Identifier: AGPL-3.0-or-later
//! Every mail porter writes, in both languages, as plain text and as a page. The page holds nothing from elsewhere and
//! has its styles on every element: mail programs drop the rest.

use maud::{DOCTYPE, PreEscaped, html};
use signin::link::Purpose;
use web::Lang;

pub struct Letter {
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// Where the mail comes from, as the configuration says.
#[derive(Clone, Copy)]
pub struct Site<'a> {
    pub domain: &'a str,
    pub origin: &'a str,
}

/// What somebody is told about, so that a stranger in their account does not stay unnoticed.
#[derive(Debug, Clone, Copy)]
pub enum Event<'a> {
    NewPassword,
    NewKey,
    KeyGone,
    NewToken,
    TokenRenewed,
    Recovered,
    NewDevice,
    NewEmail,
    NewBackup,
    BackupGone,
    NewCodes,
    CodesGone,
    /// On a new device, in a helper's app of this name.
    InApp(&'a str),
}

struct Draft<'a> {
    title: String,
    say: String,
    facts: Vec<(&'a str, &'a str)>,
    /// Before the button.
    ask: &'a str,
    button: &'a str,
    link: &'a str,
    /// Below it, smaller.
    small: Vec<String>,
}

impl Draft<'_> {
    fn letter(self, l: Lang, site: Site<'_>) -> Letter {
        let foot = match l {
            Lang::En => format!("Automatic mail from {}. Nobody reads the replies.", site.domain),
            Lang::Es => format!("Correo automático de {}. Nadie lee las respuestas.", site.domain),
        };
        let mut parts = vec![self.say.clone()];
        if !self.facts.is_empty() {
            let facts = self.facts.iter().map(|(k, v)| format!("{k}: {v}"));
            parts.push(facts.collect::<Vec<_>>().join("\n"));
        }
        let ask = if self.ask.is_empty() { self.button } else { self.ask };
        parts.push(format!("{}:\n{}", ask.trim_end_matches(['.', ':']), self.link));
        parts.extend(self.small.iter().cloned());
        parts.push(format!("-- \n{foot}"));
        Letter {
            text: parts.join("\n\n") + "\n",
            html: self.page(l, &foot),
            subject: self.title,
        }
    }

    fn page(&self, l: Lang, foot: &str) -> String {
        let p = "margin:0 0 16px;font-size:16px;line-height:24px";
        let small = "margin:0 0 8px;font-size:14px;line-height:20px;color:#666666";
        let copy = l.t(
            "If the button does not work, open this address:",
            "Si el botón no funciona, abre esta dirección:",
        );
        let page = html! {
            (DOCTYPE)
            html lang=(l.code()) {
                head {
                    meta charset="utf-8";
                    meta name="viewport" content="width=device-width";
                    meta name="color-scheme" content="light dark";
                    title { (self.title) }
                    style { (PreEscaped("@media (prefers-color-scheme: dark) {
.all { background: #161616 !important; color: #e6e6e6 !important; } .soft { color: #9f9f9f !important; }
.go { background: #e6e6e6 !important; } .go a { color: #161616 !important; } .at { color: #7ea6ff !important; }
.end { border-color: #2c2c2c !important; } }")) }
                }
                body.all style="margin:0;padding:0;background:#ffffff;color:#1b1b1b" {
                    table.all role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#ffffff;color:#1b1b1b" {
                        tr { td style="padding:28px 20px;font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif" {
                            div style="max-width:520px" {
                                h1 style="margin:0 0 16px;font-size:22px;line-height:28px;font-weight:700" { (self.title) }
                                p style=(p) { (self.say) }
                                @if !self.facts.is_empty() {
                                    table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 16px" {
                                        @for (k, v) in &self.facts { tr {
                                            td.soft style="padding:2px 16px 2px 0;font-size:14px;line-height:20px;color:#666666" { (k) }
                                            td style="padding:2px 0;font-size:14px;line-height:20px;font-weight:600" { (v) }
                                        } }
                                    }
                                }
                                @if !self.ask.is_empty() { p style=(p) { (self.ask) } }
                                table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 24px" {
                                    tr { td.go bgcolor="#1b1b1b" style="background:#1b1b1b;border-radius:3px" {
                                        a href=(self.link) style="display:inline-block;padding:12px 20px;font-size:16px;line-height:20px;font-weight:600;color:#ffffff;text-decoration:none" { (self.button) }
                                    } }
                                }
                                @for s in &self.small { p.soft style=(small) { (s) } }
                                div.end style="margin-top:24px;padding-top:12px;border-top:1px solid #e2e2e2" {
                                    p.soft style="margin:0 0 12px;font-size:12px;line-height:18px;color:#666666" { (copy) br;
                                        a.at href=(self.link) style="color:#1a55c4;word-break:break-all" { (self.link) } }
                                    p.soft style="margin:0;font-size:12px;line-height:18px;color:#666666" { (foot) }
                                }
                            }
                        } }
                    }
                }
            }
        };
        page.into_string()
    }
}

/// `place`: the address it came from.
pub fn warning(e: Event<'_>, l: Lang, name: &str, place: &str, site: Site<'_>) -> Letter {
    let new_sign_in = l.t("New sign-in to your account", "Nuevo acceso a tu cuenta");
    let in_app = match (e, l) {
        (Event::InApp(app), Lang::En) => format!("Somebody signed in to {app} with your account, on a new device."),
        (Event::InApp(app), Lang::Es) => format!("Alguien ha entrado en {app} con tu cuenta, en un dispositivo nuevo."),
        _ => String::new(),
    };
    let (title, say) = match e {
        Event::NewPassword => (
            l.t("Your password was changed", "Se ha cambiado tu contraseña"),
            l.t(
                "The password of your account was changed.",
                "Se ha cambiado la contraseña de tu cuenta.",
            ),
        ),
        Event::NewKey => (
            l.t("A key was added to your account", "Se ha añadido una llave a tu cuenta"),
            l.t(
                "Your account can now be opened with a new key.",
                "Ahora se puede entrar en tu cuenta con una llave nueva.",
            ),
        ),
        Event::KeyGone => (
            l.t(
                "A key was removed from your account",
                "Se ha quitado una llave de tu cuenta",
            ),
            l.t(
                "One of the keys of your account no longer works.",
                "Una de las llaves de tu cuenta ya no sirve.",
            ),
        ),
        Event::NewToken => (
            l.t("An app token was made", "Se ha creado una clave de app"),
            l.t(
                "An app can now use your account with a token of its own, without your password.",
                "Una app puede usar ahora tu cuenta con una clave propia, sin tu contraseña.",
            ),
        ),
        Event::TokenRenewed => (
            l.t("An app token was renewed", "Se ha renovado una clave de app"),
            l.t(
                "An app that uses your account with a token of its own can go on doing so for longer.",
                "Una app que usa tu cuenta con una clave propia puede seguir haciéndolo más tiempo.",
            ),
        ),
        Event::Recovered => (
            l.t(
                "Lost phones and keys were removed",
                "Se han quitado el teléfono y las llaves perdidas",
            ),
            l.t(
                "Somebody used a link to remove the phones and keys of your account.",
                "Alguien ha usado un enlace para quitar el teléfono y las llaves de tu cuenta.",
            ),
        ),
        Event::NewEmail => (
            l.t("A new email for your account", "Un correo nuevo para tu cuenta"),
            l.t(
                "Somebody asked to change the email of your account. It changes once the new address is confirmed.",
                "Alguien ha pedido cambiar el correo de tu cuenta. Cambiará cuando se confirme la dirección nueva.",
            ),
        ),
        Event::NewBackup => (
            l.t(
                "A backup email for your account",
                "Un correo de respaldo para tu cuenta",
            ),
            l.t(
                "Somebody asked to add a backup email to your account. It counts once it is confirmed.",
                "Alguien ha pedido añadir un correo de respaldo a tu cuenta. Contará cuando se confirme.",
            ),
        ),
        Event::BackupGone => (
            l.t("A backup email was removed", "Se ha quitado un correo de respaldo"),
            l.t(
                "One of the backup emails of your account was removed.",
                "Se ha quitado uno de los correos de respaldo de tu cuenta.",
            ),
        ),
        Event::NewCodes => (
            l.t("Codes from an app were set up", "Se han configurado códigos de una app"),
            l.t(
                "Your account now accepts codes from an app.",
                "Tu cuenta acepta ahora códigos de una app.",
            ),
        ),
        Event::CodesGone => (
            l.t(
                "Codes from an app were removed",
                "Se han quitado los códigos de una app",
            ),
            l.t(
                "Your account no longer accepts codes from an app.",
                "Tu cuenta ya no acepta códigos de una app.",
            ),
        ),
        Event::InApp(_) => (new_sign_in, &in_app[..]),
        Event::NewDevice => (
            new_sign_in,
            l.t(
                "Somebody signed in with your password from a browser not seen before.",
                "Alguien ha entrado con tu contraseña desde un navegador nuevo.",
            ),
        ),
    };
    // Whoever changed the password knows the new one, and its owner does not.
    let (page, button) = match e {
        Event::NewPassword => ("forgot", l.t("Set a new password", "Poner una contraseña nueva")),
        _ => ("password", l.t("Change my password", "Cambiar mi contraseña")),
    };
    let draft = Draft {
        title: title.into(),
        say: say.into(),
        facts: vec![
            (l.t("Account", "Cuenta"), name),
            (l.t("From the address", "Desde la dirección"), place),
        ],
        ask: l.t(
            "If it was you, there is nothing to do. If not, change your password now:",
            "Si has sido tú, no hay nada que hacer. Si no, cambia ya tu contraseña:",
        ),
        button,
        link: &format!("{}/{page}", site.origin),
        small: Vec::new(),
    };
    draft.letter(l, site)
}

/// App tokens that end soon, by name and last day, the first to end first. `page`: where to renew.
pub fn ending(l: Lang, name: &str, all: &[(String, String)], page: &str, site: Site<'_>) -> Letter {
    let one = all.len() == 1;
    let pick = |a: [&'static str; 2], b: [&'static str; 2]| if one { l.t(a[0], a[1]) } else { l.t(b[0], b[1]) };
    let title = pick(
        ["An app token ends soon", "Una clave de app caduca pronto"],
        ["App tokens end soon", "Varias claves de apps caducan pronto"],
    );
    let say = pick(
        [
            "After that day, the app or script that uses it no longer gets in.",
            "Después de ese día, la app o el script que la usa dejará de entrar.",
        ],
        [
            "After those days, the apps and scripts that use them no longer get in.",
            "Después de esos días, las apps y scripts que las usan dejarán de entrar.",
        ],
    );
    let account = (l.t("Account", "Cuenta"), name);
    let draft = Draft {
        title: title.into(),
        say: say.into(),
        facts: std::iter::once(account)
            .chain(all.iter().map(|(k, day)| (&k[..], &day[..])))
            .collect(),
        ask: pick(
            [
                "Still in use? Renew it. The token stays the same, so nothing changes in the app:",
                "¿La sigues usando? Renuévala. La clave es la misma, así que nada cambia en la app:",
            ],
            [
                "Still in use? Renew them. The tokens stay the same, so nothing changes in the apps:",
                "¿Las sigues usando? Renuévalas. Las claves son las mismas, así que nada cambia en las apps:",
            ],
        ),
        button: pick(["Renew it", "Renovarla"], ["See my tokens", "Ver mis claves"]),
        link: &format!("{}{page}", site.origin),
        small: vec![
            pick(
                [
                    "If you no longer need it, do nothing.",
                    "Si ya no la necesitas, no hagas nada.",
                ],
                [
                    "Do nothing for those you no longer need.",
                    "Con las que ya no necesites, no hagas nada.",
                ],
            )
            .into(),
        ],
    };
    draft.letter(l, site)
}

/// A code to type into the page that asked for it.
pub fn code(l: Lang, name: &str, code: &str, place: &str, site: Site<'_>) -> Letter {
    let draft = Draft {
        title: l.t("Your code", "Tu código").into(),
        say: l
            .t(
                "Type this code into the page that asked for it. It works for 15 minutes. Give it to nobody.",
                "Escribe este código en la página que lo pidió. Sirve durante 15 minutos. No se lo des a nadie.",
            )
            .into(),
        facts: vec![
            (l.t("Code", "Código"), code),
            (l.t("Account", "Cuenta"), name),
            (l.t("From the address", "Desde la dirección"), place),
        ],
        ask: l.t(
            "Not you? Then somebody knows your password. Change it now:",
            "¿No eres tú? Entonces alguien sabe tu contraseña. Cámbiala ya:",
        ),
        button: l.t("Change my password", "Cambiar mi contraseña"),
        link: &format!("{}/password", site.origin),
        small: Vec::new(),
    };
    draft.letter(l, site)
}

/// `who`: the account it is about. An invite has a letter of its own.
pub fn with_link(p: Purpose, l: Lang, who: &str, site: Site<'_>, link: &str) -> Letter {
    let at = site.domain;
    let ignore = l.t(
        "Not you? Ignore this mail: nothing changes.",
        "¿No eres tú? Ignora este correo: nada cambia.",
    );
    let week = l.t("The link works for 7 days.", "El enlace sirve durante 7 días.");
    let day = l.t(
        "The link works once, for a day.",
        "El enlace sirve una vez, durante un día.",
    );
    let (title, say, button, small) = match p {
        Purpose::Invite => return invite(l, at, None, site, link),
        Purpose::ConfirmEmail => (
            l.t("Confirm your email", "Confirma tu correo"),
            match l {
                Lang::En => format!(
                    "The account \"{who}\" at {at} gave this address. Confirm that it is yours, and you can use it if you forget your password."
                ),
                Lang::Es => format!(
                    "La cuenta «{who}» de {at} ha dado esta dirección. Confirma que es tuya y podrás usarla si olvidas tu contraseña."
                ),
            },
            l.t("Confirm my email", "Confirmar mi correo"),
            [week, ignore],
        ),
        Purpose::ConfirmBackup => (
            l.t("Confirm your backup email", "Confirma tu correo de respaldo"),
            match l {
                Lang::En => format!(
                    "The account \"{who}\" at {at} wants to use this address as a backup, in case its password is lost. Confirm it only if the account is yours."
                ),
                Lang::Es => format!(
                    "La cuenta «{who}» de {at} quiere usar esta dirección como respaldo, por si pierde su contraseña. Confírmala solo si la cuenta es tuya."
                ),
            },
            l.t("Confirm this address", "Confirmar esta dirección"),
            [week, ignore],
        ),
        Purpose::NewPassword => (
            l.t("Set a new password", "Pon una contraseña nueva"),
            match l {
                Lang::En => format!("Here you can choose a new password for the account \"{who}\" at {at}."),
                Lang::Es => format!("Aquí puedes elegir una contraseña nueva para la cuenta «{who}» de {at}."),
            },
            l.t("Choose a new password", "Elegir una contraseña nueva"),
            [day, ignore],
        ),
        Purpose::Recover => (
            l.t("Sign in without your phone or key", "Entra sin tu teléfono o llave"),
            match l {
                Lang::En => format!(
                    "This removes the lost phone and keys from the account \"{who}\" at {at}. You still need your password to sign in."
                ),
                Lang::Es => format!(
                    "Esto quita el teléfono y las llaves perdidas de la cuenta «{who}» de {at}. Sigues necesitando tu contraseña para entrar."
                ),
            },
            l.t("Remove what I lost", "Quitar lo que he perdido"),
            [
                day,
                l.t(
                    "Not you? Then somebody knows your password: change it now.",
                    "¿No eres tú? Entonces alguien sabe tu contraseña: cámbiala ya.",
                ),
            ],
        ),
    };
    let small = small.map(String::from).to_vec();
    let (title, facts, ask) = (title.into(), Vec::new(), "");
    Draft {
        title,
        say,
        facts,
        ask,
        button,
        link,
        small,
    }
    .letter(l, site)
}

/// `days`: how long it still works.
pub fn invite(l: Lang, by: &str, days: Option<i64>, site: Site<'_>, link: &str) -> Letter {
    let at = site.domain;
    let title = match l {
        Lang::En => format!("You are invited to {at}"),
        Lang::Es => format!("Tienes una invitación a {at}"),
    };
    let say = match l {
        Lang::En => {
            format!("{by} invites you to {at}, a private server. Choose a name and a password to make your account.")
        }
        Lang::Es => format!(
            "{by} te invita a {at}, un servidor privado. Elige un nombre y una contraseña para crear tu cuenta."
        ),
    };
    let mut small = Vec::new();
    if let Some(days) = days {
        small.push(match (l, days) {
            (Lang::En, ..=1) => "The invite works once, for a day.".into(),
            (Lang::Es, ..=1) => "La invitación sirve una vez, durante un día.".into(),
            (Lang::En, n) => format!("The invite works once, for {n} days."),
            (Lang::Es, n) => format!("La invitación sirve una vez, durante {n} días."),
        });
    }
    small.push(
        l.t(
            "It is for you alone: do not pass this mail on.",
            "Es solo para ti: no reenvíes este correo.",
        )
        .into(),
    );
    let button = l.t("Make my account", "Crear mi cuenta");
    let (facts, ask) = (Vec::new(), "");
    Draft {
        title,
        say,
        facts,
        ask,
        button,
        link,
        small,
    }
    .letter(l, site)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: Site = Site {
        domain: "example.org",
        origin: "https://auth.example.org",
    };

    fn all(l: Lang) -> Vec<Letter> {
        let link = "https://auth.example.org/confirm?code=0123456789abcdef";
        let to = [
            Purpose::ConfirmEmail,
            Purpose::ConfirmBackup,
            Purpose::NewPassword,
            Purpose::Recover,
        ];
        let mut all: Vec<_> = to.map(|p| with_link(p, l, "ana", SITE, link)).into();
        all.push(invite(l, "bob", Some(7), SITE, link));
        all.push(code(l, "ana", "01234567", "203.0.113.7", SITE));
        all.push(warning(Event::NewPassword, l, "ana", "203.0.113.7", SITE));
        all.push(warning(Event::InApp("Films"), l, "ana", "203.0.113.7", SITE));
        all.push(warning(Event::TokenRenewed, l, "ana", "203.0.113.7", SITE));
        let two = [("Phone", "9 January 2027"), ("Calendar", "12 January 2027")].map(|(k, d)| (k.into(), d.into()));
        all.push(ending(l, "ana", &two[..1], "/tokens/renew?id=0123456789ab", SITE));
        all.push(ending(l, "ana", &two, "/tokens", SITE));
        all
    }

    /// With PORTER_LETTERS=DIRECTORY they are written there too, to be looked at.
    #[test]
    fn both_forms_say_the_same_and_load_nothing() {
        for (l, code) in [(Lang::En, "en"), (Lang::Es, "es")] {
            for (n, m) in all(l).into_iter().enumerate() {
                let link = m.text.split_whitespace().find(|w| w.starts_with("https://")).unwrap();
                assert_eq!(m.html.matches(&format!("href=\"{link}\"")).count(), 2, "{}", m.html);
                assert!(m.html.contains("example.org") && m.text.contains("example.org"));
                assert!(!["<img", "<link", "<script", "url("].iter().any(|w| m.html.contains(w)));
                assert!(!m.subject.contains('\n'));
                if let Ok(to) = std::env::var("PORTER_LETTERS") {
                    std::fs::write(format!("{to}/{n}-{code}.html"), &m.html).unwrap();
                    std::fs::write(format!("{to}/{n}-{code}.txt"), format!("{}\n\n{}", m.subject, m.text)).unwrap();
                }
            }
        }
    }

    #[test]
    fn a_name_is_only_text() {
        let m = warning(
            Event::InApp("<b>Films</b>"),
            Lang::En,
            "<i>ana</i>",
            "203.0.113.7",
            SITE,
        );
        assert!(!m.html.contains("<b>") && !m.html.contains("<i>") && m.html.contains("&lt;i&gt;ana"));
    }
}
