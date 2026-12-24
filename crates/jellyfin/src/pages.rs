// SPDX-License-Identifier: AGPL-3.0-or-later
//! The gate's own pages: signing a browser in through porter, and one-time codes for apps.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Form, Json, Query, State as Ext};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use inside::Pass;
use serde::{Deserialize, Serialize};

use crate::config::{Browser, Password};
use crate::creds::Device;
use crate::http::{App, From, LONG, SIGNED_IN, broken};
use crate::people::Entry;
use crate::state::hash;
use crate::ui;
use crate::{page, unix_now};

/// This browser prefers Jellyfin's own form.
pub const PREFERS_FORM: &str = "porter_form";

/// Someone porter knows, with the Jellyfin account linked to them.
struct Visitor {
    jellyfin: String,
    /// At porter: forms belong to them.
    person: String,
}

fn look<'a>(app: &'a App, headers: &HeaderMap) -> ui::Look<'a> {
    let asked = headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok());
    ui::Look {
        base: &app.cfg.base_path,
        lang: web::Lang::accepted(asked.unwrap_or_default()),
    }
}

/// Who opened this page, or the page to show instead.
async fn visitor(app: &Arc<App>, headers: &HeaderMap, ip: IpAddr) -> Result<Visitor, Option<Response>> {
    let l = look(app, headers);
    let say = |title, text| Some(page::respond(ui::message(&l, title, text)));
    let not_allowed = ("Not allowed", "Sin permiso");
    let host = app.cfg.public_origin.trim_start_matches("https://");
    let Some(Pass { user, factors }) = app.porter.visitor(headers, host, unix_now()) else {
        return Err(None);
    };
    let Some(account) = app.cfg.by_person(&user) else {
        let (all, name) = (app.clone(), user.clone());
        let work = async move {
            match &all.people {
                Some(p) => p.known(&all.jellyfin, &all.state, &name).await,
                None => Ok(Entry::Unknown),
            }
        };
        let entry = crate::to_the_end(work).await;
        return match entry.unwrap_or_else(|| Err(anyhow::anyhow!("it panicked"))) {
            Ok(Entry::Welcome(u)) => Ok(Visitor {
                jellyfin: u.name,
                person: user,
            }),
            Ok(Entry::Refused(why)) => {
                tracing::warn!(target: "gate", %ip, user, "sign-in refused: {why}");
                let text = (
                    "Your account may not use Jellyfin now.",
                    "Tu cuenta no puede usar Jellyfin ahora.",
                );
                Err(say(not_allowed, text))
            }
            Ok(Entry::Unknown) => Err(say(
                ("No Jellyfin account", "Sin cuenta de Jellyfin"),
                ("Your account does not open Jellyfin.", "Tu cuenta no abre Jellyfin."),
            )),
            Err(e) => Err(Some(broken("letting a visitor in", &e))),
        };
    };
    // A network rule may have let a password-only session through.
    if account.password == Password::Never && factors < 2 {
        return Err(say(
            ("One more step needed", "Falta un paso"),
            (
                "This account needs a key or a code. Sign in with one, then open Jellyfin again.",
                "Esta cuenta necesita una llave o un código. Entra con uno y abre Jellyfin otra vez.",
            ),
        ));
    }
    Ok(Visitor {
        jellyfin: account.jellyfin.clone(),
        person: user,
    })
}

#[derive(Deserialize)]
pub struct StartQuery {
    /// The visitor pressed "Sign in".
    go: Option<String>,
    /// Coming back from porter: do not send them there again.
    back: Option<String>,
}

impl App {
    fn to_portal(&self, to: &str) -> Response {
        // `to` is one of our own fixed paths: only its `?` and `=` need encoding.
        let rd = format!("{}{to}", self.cfg.public_origin)
            .replace('?', "%3F")
            .replace('=', "%3D");
        Redirect::to(&format!("{}/?rd={rd}", self.cfg.porter_origin)).into_response()
    }
}

pub async fn start(
    Ext(app): Ext<Arc<App>>,
    From(ip): From,
    Query(q): Query<StartQuery>,
    headers: HeaderMap,
) -> Response {
    let l = look(&app, &headers);
    match visitor(&app, &headers, ip).await {
        Ok(v) => page::respond(ui::entering(&l, &app.csrf.token(&v.person))),
        Err(Some(page)) => page,
        Err(None) if q.back.is_some() => page::respond(ui::message(
            &l,
            ("Not signed in", "No has entrado"),
            (
                "Open Jellyfin again to retry.",
                "Abre Jellyfin otra vez para probar de nuevo.",
            ),
        )),
        Err(None) if q.go.is_some() || app.cfg.browser == Browser::Porter => {
            app.to_portal(&format!("{}?back=1", app.cfg.start()))
        }
        Err(None) => page::respond(ui::choose(&l)),
    }
}

#[derive(Deserialize)]
pub struct IssueForm {
    csrf: String,
    device_id: String,
}

#[derive(Serialize)]
struct Issued {
    server_id: String,
    user_id: String,
    token: String,
}

pub async fn issue(Ext(app): Ext<Arc<App>>, From(ip): From, headers: HeaderMap, Json(f): Json<IssueForm>) -> Response {
    let Ok(v) = visitor(&app, &headers, ip).await else {
        return (StatusCode::UNAUTHORIZED, "sign in again").into_response();
    };
    if !app.csrf.check(&headers, &app.cfg.public_origin, &v.person, &f.csrf) {
        return (StatusCode::FORBIDDEN, "reload the page and try again").into_response();
    }
    let d = Device {
        client: "Jellyfin Web".into(),
        device: "Browser".into(),
        id: crate::creds::short(&f.device_id),
        version: env!("CARGO_PKG_VERSION").into(),
    };
    let l = match app.jellyfin.user_named(&v.jellyfin).await {
        Ok(Some(u)) if !u.policy.is_disabled => app.jellyfin.issue(&u, &d, ip).await,
        Ok(_) => return (StatusCode::FORBIDDEN, "no active Jellyfin account").into_response(),
        Err(e) => Err(e),
    };
    let l = match l {
        Ok(l) => l,
        Err(e) => return broken("signing a browser in", &e),
    };
    app.record(&l, &d, "porter", ip);
    let cookie = app.set_cookie(SIGNED_IN, &hash(&l.token), LONG);
    let mut r = Json(Issued {
        server_id: l.server_id,
        user_id: l.user.id,
        token: l.token,
    })
    .into_response();
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.append(header::SET_COOKIE, cookie);
    h.append(header::SET_COOKIE, app.set_cookie(PREFERS_FORM, "", 0));
    r
}

pub async fn form(Ext(app): Ext<Arc<App>>) -> Response {
    let mut r = Redirect::to("/web/").into_response();
    r.headers_mut()
        .append(header::SET_COOKIE, app.set_cookie(PREFERS_FORM, "1", LONG));
    r
}

pub async fn code_page(Ext(app): Ext<Arc<App>>, From(ip): From, headers: HeaderMap) -> Response {
    let base = &app.cfg.base_path;
    match visitor(&app, &headers, ip).await {
        Ok(v) => page::respond(ui::code(&look(&app, &headers), &app.csrf.token(&v.person), None)),
        Err(Some(page)) => page,
        Err(None) => app.to_portal(&format!("{base}/code")),
    }
}

#[derive(Deserialize)]
pub struct CodeForm {
    csrf: String,
}

pub async fn code_make(
    Ext(app): Ext<Arc<App>>,
    From(ip): From,
    headers: HeaderMap,
    Form(f): Form<CodeForm>,
) -> Response {
    let base = &app.cfg.base_path;
    let v = match visitor(&app, &headers, ip).await {
        Ok(v) => v,
        Err(Some(page)) => return page,
        Err(None) => return app.to_portal(&format!("{base}/code")),
    };
    if !app.csrf.check(&headers, &app.cfg.public_origin, &v.person, &f.csrf) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let code = app.codes.new_for(&v.jellyfin, unix_now());
    tracing::info!(target: "gate", %ip, user = v.jellyfin, "made a one-time code");
    page::respond(ui::code(&look(&app, &headers), &f.csrf, Some(&code)))
}
