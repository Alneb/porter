// SPDX-License-Identifier: AGPL-3.0-or-later
//! Every mail porter writes, in both languages.

use signin::link::Purpose;
use web::Lang;

pub struct Letter {
    pub subject: String,
    pub text: String,
}

/// What somebody is told about, so that a stranger in their account does not stay unnoticed.
#[derive(Debug, Clone, Copy)]
pub enum Event<'a> {
    NewPassword,
    NewKey,
    KeyGone,
    NewToken,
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

pub fn warning(e: Event<'_>, l: Lang, name: &str, place: &str, origin: &str) -> Letter {
    let what = match e {
        Event::NewPassword => l.t("The password was changed.", "Se ha cambiado la contraseña."),
        Event::NewKey => l.t("A key was added.", "Se ha añadido una llave."),
        Event::KeyGone => l.t("A key was removed.", "Se ha quitado una llave."),
        Event::NewToken => l.t("An app token was made.", "Se ha creado una clave de app."),
        Event::Recovered => l.t(
            "Lost phones and keys were removed with a link.",
            "Se han quitado con un enlace el teléfono y las llaves perdidas.",
        ),
        Event::NewEmail => l.t(
            "Somebody asked to change the email of the account.",
            "Alguien ha pedido cambiar el correo de la cuenta.",
        ),
        Event::NewBackup => l.t(
            "Somebody asked to add a backup email to the account.",
            "Alguien ha pedido añadir un correo de respaldo a la cuenta.",
        ),
        Event::BackupGone => l.t("A backup email was removed.", "Se ha quitado un correo de respaldo."),
        Event::NewCodes => l.t(
            "Codes from an app were set up.",
            "Se han configurado códigos de una app.",
        ),
        Event::CodesGone => l.t(
            "Codes from an app were removed.",
            "Se han quitado los códigos de una app.",
        ),
        Event::InApp(app) => match l {
            Lang::En => &format!("Somebody signed in to {app} with the account, on a new device."),
            Lang::Es => &format!("Alguien ha entrado en {app} con la cuenta, en un dispositivo nuevo."),
        },
        Event::NewDevice => l.t(
            "Somebody signed in with the password from a browser not seen before.",
            "Alguien ha entrado con la contraseña desde un navegador nuevo.",
        ),
    };
    let text = match l {
        Lang::En => format!(
            "{name}: {what}\n\nFrom the address {place}.\n\nWas it you? Then there is nothing to do. If not, change your password now:\n{origin}/password\n"
        ),
        Lang::Es => format!(
            "{name}: {what}\n\nDesde la dirección {place}.\n\n¿Has sido tú? Entonces no hay nada que hacer. Si no, cambia ya tu contraseña:\n{origin}/password\n"
        ),
    };
    Letter {
        subject: what.trim_end_matches('.').into(),
        text,
    }
}

pub fn with_link(p: Purpose, l: Lang, link: &str) -> Letter {
    let (subject, before, after) = match p {
        Purpose::Invite => (
            l.t("You are invited", "Tienes una invitación"),
            l.t("Make your account here:", "Crea tu cuenta aquí:"),
            "",
        ),
        Purpose::ConfirmEmail => (
            l.t("Is this your email?", "¿Es este tu correo?"),
            l.t(
                "Is this your email? Say so here, and it can be used if you forget your password:",
                "¿Es este tu correo? Dilo aquí y servirá si olvidas tu contraseña:",
            ),
            l.t(
                "Not you? Then ignore this mail.",
                "¿No eras tú? Ignora este correo.",
            ),
        ),
        Purpose::ConfirmBackup => (
            l.t("Your backup email", "Tu correo de respaldo"),
            l.t(
                "Somebody wants to use this address in case they lose their password. Is it you? Say so here:",
                "Alguien quiere usar esta dirección por si pierde su contraseña. ¿Eres tú? Dilo aquí:",
            ),
            l.t(
                "Not you? Then ignore this mail.",
                "¿No eras tú? Ignora este correo.",
            ),
        ),
        Purpose::NewPassword => (
            l.t("A new password", "Una contraseña nueva"),
            l.t(
                "With this link you can set a new password. It works once, for a day:",
                "Con este enlace puedes poner una contraseña nueva. Sirve una vez, durante un día:",
            ),
            l.t(
                "Not you? Then ignore this mail; nothing changes.",
                "¿No eras tú? Ignora este correo; nada cambia.",
            ),
        ),
        Purpose::Recover => (
            l.t("Lost phone or key", "Teléfono o llave perdidos"),
            l.t(
                "With this link you can sign in without the phone or key you lost. It works once, for a day, and you still need your password:",
                "Con este enlace puedes entrar sin el teléfono o la llave que perdiste. Sirve una vez, durante un día, y sigues necesitando tu contraseña:",
            ),
            l.t(
                "Not you? Then somebody knows your password: change it now.",
                "¿No eras tú? Entonces alguien sabe tu contraseña: cámbiala ya.",
            ),
        ),
    };
    Letter {
        subject: subject.into(),
        text: format!("{before}\n\n{link}\n\n{after}").trim_end().into(),
    }
}

/// `who`: the account that asks for this address.
pub fn confirm(p: Purpose, l: Lang, who: &str, origin: &str, link: &str) -> Letter {
    let rest = with_link(p, l, link);
    let first = match l {
        Lang::En => format!("The account \"{who}\" at {origin} gave this address."),
        Lang::Es => format!("La cuenta «{who}» de {origin} ha dado esta dirección."),
    };
    Letter {
        text: format!("{first}\n\n{}", rest.text),
        ..rest
    }
}

pub fn invite(l: Lang, by: &str, link: &str) -> Letter {
    let first = match l {
        Lang::En => format!("{by} invites you."),
        Lang::Es => format!("{by} te invita."),
    };
    let rest = with_link(Purpose::Invite, l, link);
    Letter {
        text: format!("{first}\n\n{}", rest.text),
        ..rest
    }
}
