// SPDX-License-Identifier: AGPL-3.0-or-later
//! Browsers against the whole program.

mod apps;
mod gone;
mod groups;
mod more;
mod pages;
mod sign_in;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use signin::link::Purpose;
use signin::password::Passwords;
use store::{Store, params};
use tower::ServiceExt;
use web::encode;
use zeroize::Zeroizing;

use crate::app::{App, router};
use crate::config::tests::example;
use crate::visitor::{KNOWN, MAIN, SITE};

const AWAY: &str = "203.0.113.7";
const HOME: &str = "192.0.2.5";
const ORIGIN: &str = "https://auth.example.org";

struct Porter {
    app: Arc<App>,
    router: Router,
}

struct Browser<'a> {
    p: &'a Porter,
    ip: String,
    jar: HashMap<String, String>,
}

struct Got {
    status: StatusCode,
    to: String,
    who: String,
    body: String,
    set: Vec<String>,
}

async fn porter() -> Porter {
    porter_with(example()).await
}

async fn porter_with(cfg: crate::config::Config) -> Porter {
    let passwords = Passwords::with_cost((64, 1, 1), 2, 16).unwrap();
    let hash = passwords
        .hash(Zeroizing::new("right password".into()))
        .await
        .unwrap()
        .unwrap();
    let app = App::with(cfg, Store::memory().unwrap(), &[1; 32], passwords).unwrap();
    let groups = app.groups.clone();
    app.store
        .change(move |t| {
            groups.save(t)?;
            for (id, name, group) in [("a1", "ana", "user"), ("b2", "bob", "other"), ("c3", "admin", "admin")] {
                t.execute(
                    "INSERT INTO people (id, name, email, password, state, created) VALUES (?1, ?2, ?2 || '@example.net', ?3, 'active', 0)",
                    params![id, name, hash],
                )?;
                t.execute("INSERT INTO groups (person, name, listed) VALUES (?1, ?2, 1)", params![id, group])?;
            }
            Ok(())
        })
        .await
        .unwrap();
    Porter {
        router: router(app.clone()),
        app,
    }
}

impl Porter {
    fn browser(&self, ip: &str) -> Browser<'_> {
        Browser {
            p: self,
            ip: ip.into(),
            jar: HashMap::new(),
        }
    }

    async fn sql(&self, q: &'static str) {
        self.app.store.change(move |t| Ok(t.execute_batch(q)?)).await.unwrap();
    }

    async fn send(&self, r: axum::http::request::Builder, body: String) -> Got {
        let mut r = r.body(Body::from(body)).unwrap();
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        r.extensions_mut().insert(ConnectInfo(peer));
        let r = self.router.clone().oneshot(r).await.unwrap();
        let get = |n: &str| {
            r.headers()
                .get(n)
                .map(|v| v.to_str().unwrap().to_string())
                .unwrap_or_default()
        };
        let set = r
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().into())
            .collect();
        let (status, to, who) = (r.status(), get("location"), get("remote-user"));
        let body = to_bytes(r.into_body(), 1 << 20).await.unwrap();
        Got {
            status,
            to,
            who,
            body: String::from_utf8_lossy(&body).into_owned(),
            set,
        }
    }
}

impl Browser<'_> {
    fn cookies(&self) -> String {
        let all: Vec<_> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
        all.join("; ")
    }

    async fn go(&mut self, method: &str, path: &str, origin: &str, form: &[(&str, &str)]) -> Got {
        let body: Vec<_> = form.iter().map(|(k, v)| format!("{k}={}", encode(v))).collect();
        let r = Request::builder()
            .method(method)
            .uri(path)
            .header("x-real-ip", &self.ip)
            .header("cookie", self.cookies())
            .header("origin", origin)
            .header("content-type", "application/x-www-form-urlencoded");
        let g = self.p.send(r, body.join("&")).await;
        for c in &g.set {
            let (k, v) = c.split(';').next().unwrap().split_once('=').unwrap();
            if v.is_empty() {
                self.jar.remove(k)
            } else {
                self.jar.insert(k.into(), v.into())
            };
        }
        g
    }

    async fn see(&mut self, path: &str) -> Got {
        self.go("GET", path, "", &[]).await
    }

    /// Loads `page` for its token, then sends the form.
    async fn send(&mut self, page: &str, to: &str, form: &[(&str, &str)]) -> Got {
        let token = value(&self.see(page).await.body, "token");
        let form: Vec<_> = form.iter().copied().chain([("token", &token[..])]).collect();
        self.go("POST", to, ORIGIN, &form).await
    }

    async fn sign_in(&mut self, name: &str, password: &str, rd: &str) -> Got {
        self.send(
            "/signin",
            "/signin",
            &[("name", name), ("password", password), ("rd", rd), ("keep", "1")],
        )
        .await
    }

    /// nginx's question about `url` for this browser.
    async fn open(&self, url: &str) -> Got {
        let r = Request::builder()
            .uri("/api/authz/auth-request")
            .header("x-real-ip", &self.ip)
            .header("x-original-url", url)
            .header("x-original-method", "GET");
        let site = self.jar.get(SITE).map(|v| format!("{SITE}={v}")).unwrap_or_default();
        self.p.send(r.header("cookie", site), String::new()).await
    }
}

fn value(body: &str, name: &str) -> String {
    let at = body.find(&format!("name=\"{name}\" value=\"")).expect("a form");
    body[at..].split('"').nth(3).unwrap().to_string()
}

const PHOTOS: &str = "https://photos.example.org/album?x=1";
const ROUTER: &str = "https://router.example.org/";

thread_local! {
    static LOG: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Keeps what each thread writes to the log: a test has one of its own.
struct Pen;

impl std::io::Write for Pen {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        LOG.with_borrow_mut(|l| l.extend(b));
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What this test wrote since it asked last.
fn log() -> String {
    static ON: std::sync::Once = std::sync::Once::new();
    ON.call_once(|| {
        let to = tracing_subscriber::fmt().with_ansi(false).with_writer(|| Pen);
        tracing::subscriber::set_global_default(to.finish()).unwrap();
    });
    String::from_utf8(LOG.take()).unwrap()
}

/// The owner at home with two factors, without going through a key.
async fn owner(p: &Porter) -> Browser<'_> {
    let mut b = p.browser(HOME);
    b.sign_in("admin", "right password", "").await;
    p.sql("UPDATE sessions SET second_at = first_at WHERE person = 'c3'")
        .await;
    b
}

fn link_in(body: &str, page: &str) -> String {
    let start = format!("{ORIGIN}/{page}?code=");
    let at = body.find(&start).expect("a link") + ORIGIN.len();
    body[at..].chars().take_while(|c| !"\"\n &".contains(*c)).collect()
}

impl Porter {
    /// The code an app would show for the secret on `who`'s /codes page.
    async fn new_code(&self, sealed: &str, who: &'static str) -> String {
        use base64::Engine;
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(sealed).unwrap();
        let app = self.app.clone();
        let work = move |t: &store::Transaction| {
            let q = "SELECT s.id FROM sessions s JOIN people p ON p.id = s.person WHERE p.name = ?1";
            let id: String = t.query_row(q, [who], |r| r.get(0))?;
            let secret = app.seal.open(&raw, &format!("codes:new:{id}"))?;
            Ok(signin::code::now_for_tests(&secret, crate::app::now()))
        };
        self.app.store.change(work).await.unwrap()
    }

    async fn letters(&self) -> Vec<crate::mail::Sealed> {
        let app = self.app.clone();
        self.app
            .store
            .change(move |t| crate::mail::all(t, &app.seal))
            .await
            .unwrap()
    }
}

const BACK: &str = "https://photos.example.org/auth/login";

/// A phone app's own address.
const PHONE: &str = "app.photos:///back";

/// An app that wants one factor, and one that wants both.
async fn with_apps() -> Porter {
    porter_with(apps_config()).await
}

fn apps_config() -> crate::config::Config {
    let mut cfg = example();
    let one = |id: &str, group: &str, both: bool| {
        serde_json::json!({"id": id, "name": id, "auth": "none", "pkce": true, "redirects": [BACK, PHONE],
            "scopes": ["openid", "profile", "offline_access"], "opens": [{"group": group, "both": both}, {"group": "admin", "both": true}]})
    };
    let key = concat!(env!("CARGO_MANIFEST_DIR"), "/../oidc/tests/only-for-tests.pem");
    let c = serde_json::json!({"key_file": key, "clients": [one("photos", "user", false), one("books", "user", true), one("music", "films", true), one("tales", "series", true)]});
    cfg.openid = Some(serde_json::from_value(c).unwrap());
    cfg
}

fn wish(app: &str, more: &str) -> String {
    format!(
        "/api/oidc/authorization?client_id={app}&redirect_uri={}&response_type=code&scope=openid+profile+offline_access&state=st&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256{more}",
        encode(BACK)
    )
}

impl Browser<'_> {
    /// From the app to our page about it.
    async fn app(&mut self, app: &str, more: &str) -> String {
        let to = self.see(&wish(app, more)).await.to;
        assert!(to.starts_with("/app?ask="), "{to}");
        to
    }

    async fn pick(&mut self, page: &str, name: &str, form: &[(&str, &str)]) -> Got {
        let body = self.see(page).await.body;
        let at = body
            .find(&format!("<strong>{name}</strong>"))
            .unwrap_or_else(|| panic!("{name} is not there"));
        let from = body[..at].rfind("name=\"id\" value=\"").unwrap_or(0);
        let id = value(&body[from..], "id");
        self.pick_id(page, &id, form).await
    }

    async fn pick_id(&mut self, page: &str, id: &str, form: &[(&str, &str)]) -> Got {
        let ask = page.strip_prefix("/app?ask=").unwrap();
        let form: Vec<_> = form.iter().copied().chain([("id", id), ("rd", ask)]).collect();
        self.send("/accounts", "/app", &form).await
    }
}

impl Porter {
    /// Whom the app gets for what it was sent back with.
    async fn redeem(&self, app: &str, to: &str) -> (StatusCode, serde_json::Value) {
        let code = to
            .split("code=")
            .nth(1)
            .unwrap_or_else(|| panic!("no code in {to}"))
            .split('&')
            .next()
            .unwrap();
        let form = format!(
            "grant_type=authorization_code&client_id={app}&redirect_uri={}&code={code}&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            encode(BACK)
        );
        let r = Request::builder()
            .method("POST")
            .uri("/api/oidc/token")
            .header("origin", "https://photos.example.org");
        let g = self
            .send(r.header("content-type", "application/x-www-form-urlencoded"), form)
            .await;
        (g.status, serde_json::from_str(&g.body).unwrap())
    }

    async fn whose(&self, tokens: &serde_json::Value) -> String {
        let r = Request::builder().uri("/api/oidc/userinfo").header(
            "authorization",
            format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
        );
        let g = self.send(r, String::new()).await;
        serde_json::from_str::<serde_json::Value>(&g.body).unwrap()["preferred_username"]
            .as_str()
            .unwrap()
            .into()
    }
}

impl Browser<'_> {
    /// An app that signs in by itself: JSON, and no word of where it comes from.
    async fn call(&mut self, method: &str, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        self.call_as(method, path, body, &[("content-type", "application/json")])
            .await
    }

    async fn call_as(
        &mut self,
        method: &str,
        path: &str,
        body: serde_json::Value,
        headers: &[(&str, &str)],
    ) -> (u16, serde_json::Value) {
        let mut r = Request::builder()
            .method(method)
            .uri(path)
            .header("x-real-ip", &self.ip)
            .header("cookie", self.cookies());
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let g = self.p.send(r, body).await;
        for c in &g.set {
            let (k, v) = c.split(';').next().unwrap().split_once('=').unwrap();
            if v.is_empty() {
                self.jar.remove(k)
            } else {
                self.jar.insert(k.into(), v.into())
            };
        }
        (g.status.as_u16(), serde_json::from_str(&g.body).unwrap_or_default())
    }
}
