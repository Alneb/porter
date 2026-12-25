// SPDX-License-Identifier: AGPL-3.0-or-later
//! The real router against an in-process Jellyfin and porter that behave as measured
//! (docs/JELLYFIN.md): Quick Connect even signs a disabled person in.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Query};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::{get, post};
use http_body_util::BodyExt;
use inside::Person;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::http::{App, router};

const KEY: &str = "00ff00ff";
const OUTSIDE: &str = "203.0.113.7";
const HOME: &str = "192.168.1.5";
const DEVICE: &str = r#"MediaBrowser Client="Finamp", Device="Phone", DeviceId="d1", Version="1""#;
const CHROME: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36";

#[derive(Clone, Copy, Default, PartialEq)]
enum Trouble {
    #[default]
    None,
    /// Starting: every question answered with 503.
    Starting,
    Slow,
    /// Fails on one token only.
    Chokes(StatusCode),
}

const CHOKER: &str = "ffffffffffffffffffffffffffffffff";

#[derive(Default)]
struct Fake {
    /// Live tokens → user name.
    tokens: HashMap<String, String>,
    disabled: HashSet<String>,
    /// Quick Connect: secret → approved user name.
    approved: HashMap<String, String>,
    next: u32,
    /// What came with the questions anybody may ask.
    seen: Vec<String>,
    /// How often `/Users/Me` was asked.
    lookups: u32,
    /// Accounts made by the gate: id → name and policy.
    made: std::collections::BTreeMap<String, (String, Value)>,
    /// Setting a policy fails.
    no_policy: bool,
    /// So does taking an account back.
    no_delete: bool,
    /// Answers that there is nobody.
    empty: bool,
    /// Makes the account, and the answer never arrives.
    answer_lost: bool,
    trouble: Trouble,
    /// `/Users/Me` questions under way, and the most there ever were.
    asking: usize,
    most: usize,
}

type Shared = Arc<Mutex<Fake>>;

/// Counted down also when the gate gives up and the question is dropped.
struct Asking(Shared);

impl Asking {
    fn new(f: &Shared) -> Self {
        let mut i = f.lock().unwrap();
        i.asking += 1;
        i.most = i.most.max(i.asking);
        Self(f.clone())
    }
}

impl Drop for Asking {
    fn drop(&mut self) {
        self.0.lock().unwrap().asking -= 1;
    }
}

/// alice and root are administrators; every password is "pw-<name>".
const USERS: [(&str, &str, bool); 4] = [
    ("a1", "Alice", true),
    ("b1", "bob", false),
    ("c1", "carol", false),
    ("f1", "root", true),
];

impl Fake {
    fn user(&self, name: &str) -> Value {
        if let Some((id, (n, p))) = self.made.iter().find(|m| m.1.0 == name) {
            return json!({ "Id": id, "Name": n, "Policy": p });
        }
        let (id, name, admin) = USERS.iter().find(|u| u.1.eq_ignore_ascii_case(name)).unwrap();
        json!({ "Id": id, "Name": name, "Policy": { "IsAdministrator": admin, "IsDisabled": self.disabled.contains(*name) } })
    }

    fn sign_in(&mut self, name: &str) -> Json<Value> {
        self.next += 1;
        let token = format!("{:032x}", self.next);
        self.tokens.insert(token.clone(), name.into());
        Json(json!({ "User": self.user(name), "AccessToken": token, "ServerId": "5e", "SessionInfo": {} }))
    }
}

fn token_of(h: &HeaderMap) -> String {
    crate::creds::tokens(h, "").pop().unwrap_or_default()
}

async fn serve(app: axum::Router) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    a
}

async fn fake_jellyfin(f: Shared) -> SocketAddr {
    let state = |f: &Shared| f.clone();
    let accounts = fake_accounts(f.clone());
    let (a, b, c, d, e, g) = (state(&f), state(&f), state(&f), state(&f), state(&f), state(&f));
    let (i, k) = (state(&f), state(&f));
    serve(
        axum::Router::new()
            .route(
                "/Users/AuthenticateByName",
                post(move |Json(v): Json<Value>| async move {
                    if a.lock().unwrap().trouble == Trouble::Slow {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                    let name = v["Username"].as_str().unwrap().replace('ſ', "");
                    if v["Pw"] != format!("pw-{}", name.to_lowercase()) {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    Ok(a.lock().unwrap().sign_in(&name))
                }),
            )
            .route(
                "/QuickConnect/Initiate",
                post(move || async move {
                    let mut f = b.lock().unwrap();
                    f.next += 1;
                    Json(json!({ "Code": format!("{:06}", f.next), "Secret": format!("s{:06}", f.next) }))
                }),
            )
            .route(
                "/QuickConnect/Connect",
                get(
                    move |h: HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
                        k.lock().unwrap().seen.push(format!("{h:?} {q:?}"));
                        Json(json!({ "Authenticated": false }))
                    },
                ),
            )
            .route(
                "/System/Info/Public",
                get(move |h: HeaderMap| async move {
                    let mut f = i.lock().unwrap();
                    f.seen.push(format!("{h:?}"));
                    if f.trouble == Trouble::Starting {
                        return Err(StatusCode::SERVICE_UNAVAILABLE);
                    }
                    Ok(Json(
                        json!({ "LocalAddress": "http://jellyfin:8096", "Version": "12.4.0" }),
                    ))
                }),
            )
            .route(
                "/QuickConnect/Authorize",
                post(
                    move |h: HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
                        if token_of(&h) != KEY {
                            return StatusCode::UNAUTHORIZED;
                        }
                        let mut f = c.lock().unwrap();
                        let name = match f.made.get(&q["userId"]) {
                            Some(m) => m.0.clone(),
                            None => USERS.iter().find(|u| u.0 == q["userId"]).unwrap().1.into(),
                        };
                        f.approved.insert(format!("s{}", q["code"]), name);
                        StatusCode::OK
                    },
                ),
            )
            .route(
                "/Users/AuthenticateWithQuickConnect",
                post(move |Json(v): Json<Value>| async move {
                    let mut f = d.lock().unwrap();
                    match f.approved.remove(v["Secret"].as_str().unwrap()) {
                        Some(n) => Ok(f.sign_in(&n)),
                        None => Err(StatusCode::UNAUTHORIZED),
                    }
                }),
            )
            .route(
                "/Users",
                get(move |h: HeaderMap| async move {
                    let f = e.lock().unwrap();
                    if token_of(&h) != KEY {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    if f.empty {
                        return Ok(Json(Vec::new()));
                    }
                    let made = f.made.values().map(|m| m.0.as_str());
                    Ok(Json(
                        USERS
                            .iter()
                            .map(|u| u.1)
                            .chain(made)
                            .map(|n| f.user(n))
                            .collect::<Vec<_>>(),
                    ))
                }),
            )
            .route(
                "/Users/Me",
                get(move |h: HeaderMap| async move {
                    let _one = Asking::new(&g);
                    let trouble = {
                        let mut f = g.lock().unwrap();
                        f.lookups += 1;
                        f.trouble
                    };
                    match trouble {
                        Trouble::None => {}
                        Trouble::Starting => return Err(StatusCode::SERVICE_UNAVAILABLE),
                        Trouble::Chokes(s) if token_of(&h) == CHOKER => return Err(s),
                        Trouble::Chokes(_) => {}
                        Trouble::Slow => tokio::time::sleep(std::time::Duration::from_secs(9)).await,
                    }
                    let f = g.lock().unwrap();
                    f.tokens
                        .get(&token_of(&h))
                        .map(|n| Json(f.user(n)))
                        .ok_or(StatusCode::UNAUTHORIZED)
                }),
            )
            .route(
                "/Sessions/Logout",
                post(move |h: HeaderMap| async move {
                    f.lock().unwrap().tokens.remove(&token_of(&h));
                    StatusCode::NO_CONTENT
                }),
            )
            .merge(accounts),
    )
    .await
}

/// Making and changing accounts, as Jellyfin does it: the gate's key only.
fn fake_accounts(f: Shared) -> axum::Router {
    use axum::extract::Path;
    let (a, b, c) = (f.clone(), f.clone(), f.clone());
    axum::Router::new()
        .route(
            "/Library/VirtualFolders",
            get(|| async { Json(json!([{ "Name": "Films", "ItemId": "f1" }, { "Name": "Private", "ItemId": "p1" }])) }),
        )
        .route(
            "/Users/New",
            post(move |h: HeaderMap, Json(v): Json<Value>| async move {
                assert_eq!(token_of(&h), KEY);
                assert!(v["Password"].as_str().unwrap().len() == 64);
                let mut f = a.lock().unwrap();
                f.next += 1;
                let (id, name) = (format!("ee{:04}", f.next), v["Name"].as_str().unwrap().to_string());
                let policy =
                    json!({ "IsAdministrator": false, "IsDisabled": false, "EnableAllFolders": true, "Other": 7 });
                f.made.insert(id, (name.clone(), policy));
                if f.answer_lost {
                    return Err(StatusCode::BAD_GATEWAY);
                }
                Ok(Json(f.user(&name)))
            }),
        )
        .route(
            "/Users/{id}",
            get(move |Path(id): Path<String>| async move {
                let f = b.lock().unwrap();
                Json(f.user(&f.made[&id].0))
            })
            .delete(move |Path(id): Path<String>| async move {
                let mut f = c.lock().unwrap();
                if f.no_delete {
                    return StatusCode::INTERNAL_SERVER_ERROR;
                }
                f.made.remove(&id);
                StatusCode::NO_CONTENT
            }),
        )
        .route(
            "/Users/{id}/Policy",
            post(move |Path(id): Path<String>, Json(v): Json<Value>| async move {
                let mut f = f.lock().unwrap();
                if f.no_policy {
                    return StatusCode::INTERNAL_SERVER_ERROR;
                }
                f.made.get_mut(&id).unwrap().1 = v;
                StatusCode::NO_CONTENT
            }),
        )
}

/// The header nginx brings for NAME-FACTORS.
fn pass(who: &str) -> String {
    let (user, factors) = who.split_once('-').unwrap();
    let p = inside::Pass {
        user: user.into(),
        factors: factors.parse().unwrap(),
    };
    inside::seal_pass(PORTER_KEY, "jellyfin.example.com", &p, crate::unix_now())
}

#[derive(Default)]
struct Inner {
    people: BTreeMap<String, (Person, String)>,
    down: bool,
    /// What the gate said last about Jellyfin's accounts.
    said: inside::Accounts,
    /// Was it said of each password that they were here before?
    known: Vec<bool>,
    new_devices: Vec<String>,
    /// Removed; taken off once the gate says it is done.
    gone: Vec<inside::Gone>,
    ended: Vec<inside::Ended>,
    /// The next word about them gets lost.
    deaf: bool,
}

/// `porter serve` on its inner address.
#[derive(Clone, Default)]
struct FakePorter(Arc<Mutex<Inner>>);

impl FakePorter {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap()
    }

    /// In the group `active`, or paused.
    fn with(&self, name: &str, password: &str, groups: &[&str]) {
        let theirs = groups.iter().filter(|g| **g != "active");
        let p = Person {
            name: name.into(),
            active: groups.contains(&"active"),
            groups: theirs.map(|g| g.to_string()).collect(),
            guest: groups.contains(&"guest"),
            out_at: 0,
            known_as: None,
        };
        self.inner().people.insert(name.into(), (p, password.into()));
    }

    async fn answer(
        self,
        m: axum::http::Method,
        uri: axum::http::Uri,
        h: HeaderMap,
        q: Bytes,
    ) -> Result<Json<Value>, StatusCode> {
        let q: Value = serde_json::from_slice(&q).unwrap_or_default();
        assert_eq!(h[inside::KEY], PORTER_KEY);
        let mut i = self.inner();
        if i.down {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let name = q["name"].as_str().unwrap_or_default();
        Ok(Json(match uri.path() {
            "/inside/people" => {
                if !q.is_null() {
                    i.said = serde_json::from_value(q).unwrap();
                }
                json!(i.people.values().map(|p| &p.0).collect::<Vec<_>>())
            }
            "/inside/password" => {
                i.known.push(q["known"] == true);
                json!(i.people.get(name).is_some_and(|p| q["password"] == p.1))
            }
            "/inside/gone" if m == axum::http::Method::GET => json!(i.gone),
            "/inside/gone" => {
                if std::mem::take(&mut i.deaf) {
                    return Err(StatusCode::BAD_GATEWAY);
                }
                let e: inside::Ended = serde_json::from_value(q).unwrap();
                i.gone.retain(|g| !(e.done && g.name == e.name && g.how == e.how));
                i.ended.push(e);
                json!(true)
            }
            "/inside/new-device" => {
                i.new_devices.push(name.into());
                Value::Null
            }
            _ => return Err(StatusCode::NOT_FOUND),
        }))
    }

    /// The owner removes them.
    fn remove(&self, name: &str, how: inside::How) {
        let mut i = self.inner();
        let known_as = i.people.remove(name).and_then(|p| p.0.known_as);
        i.gone.retain(|g| g.name != name);
        i.gone.push(inside::Gone {
            id: format!("id-{name}"),
            name: name.into(),
            known_as,
            groups: Vec::new(),
            how,
            at: 1,
            apps: vec!["Jellyfin".into()],
        });
    }

    /// What the gate said since: done or not, and the words with it.
    fn heard(&self) -> Vec<(bool, String)> {
        let all = std::mem::take(&mut self.inner().ended);
        let text = |e: inside::Ended| (e.done, e.error.or(e.note).unwrap_or_default());
        all.into_iter().map(text).collect()
    }

    async fn serve(&self) -> SocketAddr {
        let me = self.clone();
        serve(axum::Router::new().fallback(move |m, u, h, q| me.answer(m, u, h, q))).await
    }
}

const PORTER_KEY: &str = "0123456789abcdef0123456789abcdef";

struct T {
    app: axum::Router,
    state: Arc<App>,
    jf: Shared,
}

async fn setup(edit: &[(&str, &str)]) -> T {
    let jf = Shared::default();
    let dir = crate::state::tests::tmp();
    std::fs::write(dir.join("key"), KEY).unwrap();
    std::fs::write(dir.join("porter"), PORTER_KEY).unwrap();
    let mut text = include_str!("../../../examples/jellyfin.toml")
        .replace(
            "http://jellyfin:8096",
            &format!("http://{}", fake_jellyfin(jf.clone()).await),
        )
        .replace("/run/secrets/gate.key", &dir.join("porter").display().to_string())
        .replace("/run/secrets/jellyfin-api-key", &dir.join("key").display().to_string())
        .replace("/data/jellyfin.json", &dir.join("state.json").display().to_string())
        .replace("enforce = false", "enforce = true")
        .replace("adopt_existing = true", "adopt_existing = false");
    for (from, to) in edit {
        assert!(text.contains(from), "{from}");
        text = text.replace(from, to);
    }
    let state = Arc::new(crate::build(crate::config::Config::parse(&text).unwrap()).unwrap());
    T {
        app: router(state.clone()),
        state,
        jf,
    }
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
    fn token(&self) -> String {
        assert_eq!(self.status, StatusCode::OK, "{:?}", self.body);
        self.json()["AccessToken"].as_str().unwrap().into()
    }
}

impl T {
    async fn send(&self, method: &str, path: &str, ip: &str, headers: &[(&str, &str)], body: String) -> Answer {
        let mut r = Request::builder().method(method).uri(path).header("x-real-ip", ip);
        for (k, v) in headers {
            r = r.header(*k, v.as_bytes());
        }
        let mut r = r.body(Body::from(body)).unwrap();
        r.extensions_mut()
            .insert(ConnectInfo::<SocketAddr>("172.31.255.10:1".parse().unwrap()));
        let r = self.app.clone().oneshot(r).await.unwrap();
        let (p, b) = r.into_parts();
        Answer {
            status: p.status,
            headers: p.headers,
            body: b.collect().await.unwrap().to_bytes(),
        }
    }

    /// What the proxy would be told about `method uri`.
    async fn ask(&self, method: &str, uri: &str, ip: &str, headers: &[(&str, &str)]) -> Answer {
        let mut h = headers.to_vec();
        h.extend([("x-original-method", method), ("x-original-uri", uri)]);
        self.send("GET", "/_gate/verify", ip, &h, String::new()).await
    }

    async fn code(&self, method: &str, uri: &str, ip: &str, token: Option<&str>) -> u16 {
        let v = token.map(|t| format!("MediaBrowser Token=\"{t}\""));
        let h: Vec<_> = v.iter().map(|v| ("authorization", v.as_str())).collect();
        self.ask(method, uri, ip, &h).await.status.as_u16()
    }

    async fn login(&self, name: &str, pw: &str, ip: &str) -> Answer {
        let body = json!({ "Username": name, "Pw": pw }).to_string();
        self.send(
            "POST",
            "/Users/authenticatebyname",
            ip,
            &[("authorization", DEVICE)],
            body,
        )
        .await
    }
}

#[tokio::test]
async fn only_tokens_issued_here_pass() {
    let t = setup(&[]).await;
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, None).await, 401);
    // Jellyfin would accept this one; the gate did not issue it.
    let foreign = t.jf.lock().unwrap().sign_in("bob")["AccessToken"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, Some(&foreign)).await, 401);
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, Some(KEY)).await, 401);

    let tok = t.login("bob", "pw-bob", OUTSIDE).await.token();
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, Some(&tok)).await, 204);
    assert_eq!(
        t.code("GET", &format!("/socket?api_key={tok}"), OUTSIDE, None).await,
        204
    );
    // A known token does not carry an unknown one past.
    assert_eq!(
        t.code("GET", &format!("/Users/Me?ApiKey={KEY}"), OUTSIDE, Some(&tok))
            .await,
        401
    );
    // Administration, even with a good token: only from home.
    assert_eq!(t.code("GET", "/Auth/Keys", OUTSIDE, Some(&tok)).await, 403);
    assert_eq!(t.code("GET", "/Auth/Keys", HOME, Some(&tok)).await, 204);
    assert_eq!(t.code("GET", "/web/../Users", HOME, Some(&tok)).await, 403);
    // What the gate answers itself does not get past it, even when nginx reads the path in another way.
    assert_eq!(t.code("GET", "/Branding/Configuration", OUTSIDE, None).await, 403);

    assert_eq!(t.code("POST", "/Sessions/Logout", OUTSIDE, Some(&tok)).await, 204);
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, Some(&tok)).await, 401);
}

#[tokio::test]
async fn the_owner_hears_of_somebody_known_and_of_nobody_else() {
    let rang = Arc::new(Mutex::new(Vec::<Value>::new()));
    let to = rang.clone();
    let hook = serve(axum::Router::new().route(
        "/hook",
        axum::routing::post(move |axum::Json(v): axum::Json<Value>| async move {
            to.lock().unwrap().push(v);
        }),
    ))
    .await;
    let url = format!("notify_url = \"http://{hook}/hook\"");
    let t = setup(&[("# notify_url = \"http://notify:8080/hook\"", &url)]).await;
    let film = "/Videos/9/stream.mkv?static=true";
    // Strangers: refused, silently.
    assert_eq!(t.code("GET", film, OUTSIDE, None).await, 401);
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, Some("dead")).await, 401);
    let tok = t.login("bob", "pw-bob", OUTSIDE).await.token();
    // Somebody new at bob's, before signing in; then bob typing it wrong.
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, None).await, 401);
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, Some(&tok)).await, 204);
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, None).await, 401);
    assert_eq!(t.login("bob", "wrong", OUTSIDE).await.status, 401);
    // Nor somebody at bob's trying the locked doors.
    assert_eq!(t.code("POST", "/Users/ForgotPassword", OUTSIDE, None).await, 403);
    // Now a real one, twice: it rings once.
    for _ in 0..2 {
        assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, Some("dead")).await, 401);
    }
    soon("the message", || !rang.lock().unwrap().is_empty()).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let rang = rang.lock().unwrap();
    assert_eq!(rang.len(), 1, "{rang:?}");
    assert!(rang[0]["title"].as_str().unwrap().contains("bob"));
    assert!(!rang[0].to_string().contains("dead"), "a token in a message");
}

#[tokio::test]
async fn media_without_a_token_needs_a_lease() {
    let t = setup(&[]).await;
    let (img, film) = ("/Items/9/Images/Primary", "/Videos/9/stream.mkv?static=true");
    assert_eq!(t.code("GET", img, OUTSIDE, None).await, 401);
    let tok = t.login("bob", "pw-bob", OUTSIDE).await.token();
    for p in [img, film] {
        assert_eq!(t.code("GET", p, OUTSIDE, None).await, 204, "{p}");
        assert_eq!(t.code("GET", p, "203.0.113.8", None).await, 401, "{p}");
    }
    assert_eq!(t.code("GET", "/Items", OUTSIDE, None).await, 401);
    t.code("POST", "/Sessions/Logout", OUTSIDE, Some(&tok)).await;
    assert_eq!(t.code("GET", img, OUTSIDE, None).await, 401);
}

#[tokio::test]
async fn who_may_use_a_password() {
    let t = setup(&[("password = \"always\"", "password = \"local\"")]).await;
    // carol is not listed: her Jellyfin password works anywhere.
    assert_eq!(t.login("carol", "nope", OUTSIDE).await.status, 401);
    t.login("carol", "pw-carol", OUTSIDE).await.token();
    // bob is "local", alice is "never", root is an administrator nobody listed.
    assert_eq!(t.login("bob", "pw-bob", OUTSIDE).await.status, 401);
    t.login("bob", "pw-bob", HOME).await.token();
    assert_eq!(t.login("ALICE", "pw-alice", HOME).await.status, 401);
    let before = t.jf.lock().unwrap().tokens.len();
    assert_eq!(t.login("root", "pw-root", OUTSIDE).await.status, 401);
    assert_eq!(
        t.jf.lock().unwrap().tokens.len(),
        before,
        "root's session was not ended"
    );
    t.login("root", "pw-root", HOME).await.token();
}

#[tokio::test]
async fn a_code_signs_an_app_in() {
    let t = setup(&[]).await;
    let alice = pass("alice-2");
    let me = [("x-porter-pass", &alice[..])];
    let page = t.send("GET", "/porter/code", OUTSIDE, &me, String::new()).await;
    assert_eq!(page.status, 200);
    let csrf = t.state.csrf.token("alice");
    assert!(String::from_utf8_lossy(&page.body).contains(&csrf));
    let make = |origin: &'static str| {
        let h = [
            me[0],
            ("origin", origin),
            ("content-type", "application/x-www-form-urlencoded"),
        ];
        let (t, csrf) = (&t, &csrf);
        async move {
            t.send("POST", "/porter/code", OUTSIDE, &h, format!("csrf={csrf}"))
                .await
        }
    };
    assert_eq!(make("https://evil.example.com").await.status, 403);
    let html = String::from_utf8(make("https://jellyfin.example.com").await.body.to_vec()).unwrap();
    let code = html.split("one-time\">").nth(1).unwrap().split('<').next().unwrap();
    assert_eq!(t.login("carol", code, OUTSIDE).await.status, 401);
    let tok = t.login("alice", code, OUTSIDE).await.token();
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, Some(&tok)).await, 204);
    assert_eq!(t.login("alice", code, OUTSIDE).await.status, 401);
    // Disabled: refused even with a good code, though Jellyfin would hand out a token.
    t.jf.lock().unwrap().disabled.insert("Alice".into());
    let code = t.state.codes.new_for("alice", crate::unix_now());
    assert_eq!(t.login("alice", &code, OUTSIDE).await.status, 401);
}

#[tokio::test]
async fn browsers_go_to_porter_and_apps_do_not() {
    let t = setup(&[]).await;
    let page = [
        ("user-agent", CHROME),
        ("sec-fetch-dest", "document"),
        ("sec-fetch-mode", "navigate"),
    ];
    let r = t.ask("GET", "/web/", OUTSIDE, &page).await;
    assert_eq!(
        (r.status.as_u16(), &r.headers["x-porter-redirect"]),
        (401, &"/porter/start".parse().unwrap())
    );
    assert_eq!(t.ask("GET", "/web/main.js", OUTSIDE, &page).await.status, 204);
    let tv = [page[0], ("sec-fetch-dest", "iframe"), page[2]];
    assert_eq!(t.ask("GET", "/web/index.html", OUTSIDE, &tv).await.status, 204);
    let chose = [page[0], page[1], page[2], ("cookie", "porter_form=1")];
    assert_eq!(t.ask("GET", "/web/", OUTSIDE, &chose).await.status, 204);

    // Unknown to porter: the choice, then its portal, and never back and forth.
    let anon = |p: &'static str| t.send("GET", p, OUTSIDE, &[], String::new());
    assert!(String::from_utf8_lossy(&anon("/porter/start").await.body).contains("name and password"));
    assert_eq!(
        anon("/porter/start?go=1").await.headers["location"],
        "https://auth.example.com/?rd=https://jellyfin.example.com/porter/start%3Fback%3D1"
    );
    assert_eq!(anon("/porter/start?back=1").await.status, 200);

    // Known: a token for the linked account, and the next page load goes straight in.
    let issue = |who: &'static str, origin: &'static str| {
        let body = json!({ "csrf": t.state.csrf.token(who.split('-').next().unwrap()), "device_id": "w1" });
        let t = &t;
        async move {
            let pass = pass(who);
            let h = [
                ("x-porter-pass", &pass[..]),
                ("origin", origin),
                ("content-type", "application/json"),
            ];
            t.send("POST", "/porter/issue", OUTSIDE, &h, body.to_string()).await
        }
    };
    let ours = "https://jellyfin.example.com";
    assert_eq!(issue("alice-2", "https://evil.example.com").await.status, 403);
    // Password only, not linked, not allowed.
    for s in ["alice-1", "mallory-2"] {
        assert_eq!(issue(s, ours).await.status, 401, "{s}");
    }
    let r = issue("alice-2", ours).await;
    assert_eq!(r.json()["user_id"], "a1");
    let cookie = r.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert!(!cookie.contains(r.json()["token"].as_str().unwrap()));
    let back = [page[0], page[1], page[2], ("cookie", cookie.as_str())];
    assert_eq!(t.ask("GET", "/web/", OUTSIDE, &back).await.status, 204);
}

#[tokio::test]
async fn introducing_the_gate_signs_nobody_out() {
    let t = setup(&[
        ("adopt_existing = false", "adopt_existing = true"),
        ("enforce = true", "enforce = false"),
    ])
    .await;
    // Observing: nothing is refused, and a real sign-in is adopted.
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, None).await, 204);
    let old = t.jf.lock().unwrap().sign_in("bob")["AccessToken"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(t.code("GET", "/Users/Me", OUTSIDE, Some(&old)).await, 204);
    assert!(t.state.state.knows(&crate::state::hash(&old)));
    // An API key belongs to nobody, so it is not adopted.
    t.code("GET", "/Users", OUTSIDE, Some(KEY)).await;
    assert!(!t.state.state.knows(&crate::state::hash(KEY)));
}

#[tokio::test]
async fn api_keys_work_only_where_allowed() {
    let t = setup(&[("api_key_networks = []", "api_key_networks = [\"10.9.0.0/24\"]")]).await;
    // Scripts read and refresh libraries with their key.
    for (m, p) in [
        ("GET", "/Users"),
        ("GET", "/Library/VirtualFolders"),
        ("POST", "/Items/9/Refresh"),
    ] {
        assert_eq!(t.code(m, p, "10.9.0.4", Some(KEY)).await, 204, "{p}");
        assert_eq!(t.code(m, p, HOME, Some(KEY)).await, 401, "{p}");
        assert_eq!(t.code(m, p, "10.9.0.4", None).await, 401, "{p}");
    }
    // Being there does not make a password sign-in local.
    assert_eq!(t.login("root", "pw-root", "10.9.0.4").await.status, 401);
}

const INSIDE: &str = "10.9.0.4";

async fn with_keys_inside(adopt: bool) -> T {
    let adopting = format!("adopt_existing = {adopt}");
    setup(&[
        ("api_key_networks = []", "api_key_networks = [\"10.9.0.0/24\"]"),
        ("adopt_existing = false", &adopting),
    ])
    .await
}

impl T {
    fn foreign(&self, name: &str) -> String {
        let v = self.jf.lock().unwrap().sign_in(name);
        v["AccessToken"].as_str().unwrap().into()
    }

    fn lookups(&self) -> u32 {
        self.jf.lock().unwrap().lookups
    }

    fn knows(&self, token: &str) -> bool {
        self.state.state.knows(&crate::state::hash(token))
    }
}

async fn soon(what: &str, f: impl Fn() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("never happened: {what}");
}

#[tokio::test]
async fn a_device_only_used_at_home_is_known_elsewhere() {
    let t = with_keys_inside(true).await;
    let tv = t.foreign("bob");
    // One page load, many requests: one question.
    for _ in 0..30 {
        assert_eq!(t.code("GET", "/Items", INSIDE, Some(&tv)).await, 204);
    }
    soon("adopted", || t.knows(&tv)).await;
    assert_eq!(t.lookups(), 1);
    // Away from home it passes without asking: known, not adopted on the spot.
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tv)).await, 204);
    assert_eq!(t.lookups(), 1);
}

/// Enforcing, with sign-ins from before the gate still adopted.
async fn adopting() -> T {
    with_keys_inside(true).await
}

#[tokio::test]
async fn a_device_at_home_gets_its_pictures() {
    let t = adopting().await;
    let img = "/Items/abc/Images/Primary";
    assert_eq!(t.code("GET", img, INSIDE, None).await, 401);
    let tv = t.foreign("bob");
    assert_eq!(t.code("GET", "/Items", INSIDE, Some(&tv)).await, 204);
    // At once: a page asks for its pictures right after its list.
    assert_eq!(t.code("GET", img, INSIDE, None).await, 204);
    // An API key is no device: it opens nothing for others at that address.
    let t = adopting().await;
    assert_eq!(t.code("GET", "/Items", INSIDE, Some(KEY)).await, 204);
    assert_eq!(t.code("GET", img, INSIDE, None).await, 401);
}

#[tokio::test]
async fn an_outage_signs_nobody_out() {
    let t = adopting().await;
    let img = "/Items/abc/Images/Primary";
    let (known, new) = (t.foreign("bob"), t.foreign("bob"));
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&known)).await, 204);
    let away = "198.51.100.4";
    for trouble in [Trouble::Starting, Trouble::Slow] {
        t.jf.lock().unwrap().trouble = trouble;
        t.state.strangers.answered();
        for uri in ["/Items", img] {
            assert_eq!(t.code("GET", uri, away, Some(&new)).await, 503, "{uri}");
        }
        assert_eq!(t.code("GET", img, away, None).await, 503);
        assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&known)).await, 204);
        // No sign-in at all is still no sign-in.
        assert_eq!(t.code("GET", "/Items", away, None).await, 401);
    }
    t.jf.lock().unwrap().trouble = Trouble::None;
    t.state.strangers.answered();
    assert_eq!(t.code("GET", "/Items", away, Some(&new)).await, 204);
    assert_eq!(t.code("GET", img, away, None).await, 204);
    let bad = "0123456789abcdef0123456789abcdef";
    assert_eq!(t.code("GET", "/Items", away, Some(bad)).await, 401);
}

#[tokio::test]
async fn one_odd_token_does_not_make_the_others_wait() {
    let t = adopting().await;
    for code in [500, 404, 429] {
        t.jf.lock().unwrap().trouble = Trouble::Chokes(StatusCode::from_u16(code).unwrap());
        for ip in [OUTSIDE, INSIDE] {
            let want = if ip == INSIDE { 204 } else { 503 };
            assert_eq!(t.code("GET", "/Items", ip, Some(CHOKER)).await, want);
        }
        let new = t.foreign("bob");
        assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&new)).await, 204);
    }
}

#[tokio::test]
async fn one_unanswered_question_does_not_make_the_others_wait() {
    let t = adopting().await;
    for _ in 0..5 {
        // Two misses, then an answer: never away.
        t.jf.lock().unwrap().trouble = Trouble::Starting;
        for n in 0..2 {
            let tok = format!("f{n:031x}");
            assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tok)).await, 503);
        }
        t.jf.lock().unwrap().trouble = Trouble::None;
        let new = t.foreign("bob");
        assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&new)).await, 204);
    }
}

/// `n` requests at once from outside, each with a token nobody knows.
fn flood(t: &Arc<T>, n: usize) -> tokio::task::JoinSet<u16> {
    let mut all = tokio::task::JoinSet::new();
    for n in 0..n {
        let (t, tok) = (t.clone(), format!("f{n:031x}"));
        all.spawn(async move { t.code("GET", "/Items", OUTSIDE, Some(&tok)).await });
    }
    all
}

#[tokio::test]
async fn one_stall_makes_nobody_wait_however_many_ask() {
    let t = Arc::new(adopting().await);
    t.jf.lock().unwrap().trouble = Trouble::Slow;
    let mut all = flood(&t, 48);
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    // Whoever asked by now gets no answer; whoever asks from now on does.
    t.jf.lock().unwrap().trouble = Trouble::None;
    let mut unanswered = 0;
    while let Some(c) = all.join_next().await {
        let c = c.unwrap();
        assert!([401, 503].contains(&c), "{c}");
        unanswered += usize::from(c == 503);
        // From the first miss on, a new device is let in at once.
        let (new, start) = (t.foreign("bob"), std::time::Instant::now());
        assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&new)).await, 204);
        assert!(start.elapsed().as_millis() < 1000, "{:?}", start.elapsed());
    }
    assert!(unanswered >= 4, "{unanswered}");
}

#[tokio::test]
async fn a_flood_during_an_outage_does_not_pile_up() {
    for trouble in [Trouble::Starting, Trouble::Slow] {
        let t = Arc::new(adopting().await);
        let known = t.foreign("bob");
        assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&known)).await, 204);
        t.jf.lock().unwrap().trouble = trouble;
        let start = std::time::Instant::now();
        let mut all = flood(&t, 500);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        // Devices already known do not queue behind them.
        for _ in 0..20 {
            let at = std::time::Instant::now();
            assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&known)).await, 204);
            assert!(at.elapsed().as_millis() < 500, "{:?}", at.elapsed());
        }
        while let Some(c) = all.join_next().await {
            assert_eq!(c.unwrap(), 503);
        }
        let (n, most) = (t.lookups(), t.jf.lock().unwrap().most);
        assert!(most <= 4, "{most} at once");
        assert!((2..=20).contains(&n), "{n} lookups");
        assert!(start.elapsed().as_secs() < 8, "{:?}", start.elapsed());
    }
}

#[tokio::test]
async fn keys_and_dead_tokens_used_at_home_stay_unknown() {
    let t = with_keys_inside(true).await;
    let ended = t.foreign("bob");
    t.jf.lock().unwrap().tokens.remove(&ended);
    let disabled = t.foreign("carol");
    t.jf.lock().unwrap().disabled.insert("carol".into());
    let all = [KEY, &ended, &disabled, "not-a-token", "0123456789abcdef"];
    for _ in 0..10 {
        for tok in all {
            // As before: Jellyfin itself judges these there.
            assert_eq!(t.code("GET", "/Items", INSIDE, Some(tok)).await, 204);
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // One question each; "not-a-token" cannot be one, so none.
    soon("asked", || t.lookups() == 4).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(t.lookups(), 4);
    for tok in all {
        assert!(!t.knows(tok), "{tok}");
        assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(tok)).await, 401);
    }
}

#[tokio::test]
async fn nothing_is_learnt_at_home_once_adopting_is_off() {
    let t = with_keys_inside(false).await;
    let tv = t.foreign("bob");
    assert_eq!(t.code("GET", "/Items", INSIDE, Some(&tv)).await, 204);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!((t.lookups(), t.knows(&tv)), (0, false));
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tv)).await, 401);
}

/// A gate that also knows porter's people: ana (normal), gus (guest), carol without Jellyfin.
async fn with_people() -> (T, FakePorter) {
    let mut t = setup(&[]).await;
    let dir = crate::state::tests::tmp();
    let text = include_str!("../../../examples/jellyfin.toml");
    let text: String = text[text.find("# [people]").unwrap()..]
        .lines()
        .map(|l| format!("{}\n", l.trim_start_matches("# ")))
        .collect();
    let text = text
        .replace("[\"Films\", \"Series\"]", "[\"Films\"]")
        .replace("[\"Films in Spanish\"]", "[\"Private\"]");
    #[derive(serde::Deserialize)]
    struct Part {
        people: crate::config::People,
    }
    let part: Part = toml::from_str(&text).unwrap();
    let fake = FakePorter::default();
    fake.with("ana", "dir-ana", &["active", "jellyfin-1"]);
    fake.with("gus", "dir-gus", &["active", "jellyfin-1", "guest"]);
    fake.with("carol", "dir-carol", &["active"]);
    std::fs::write(dir.join("porter"), PORTER_KEY).unwrap();
    let url = format!("http://{}", fake.serve().await);
    let porter = Arc::new(crate::porter::Porter::new(&url, &dir.join("porter")).unwrap());
    let people = crate::people::People::open(
        part.people,
        &dir.join("state.json"),
        porter,
        [("bob".into(), "bob".into()), ("alice".into(), "alice".into())].into(),
    )
    .unwrap();
    t.app = axum::Router::new();
    let app = Arc::get_mut(&mut t.state).expect("the router is gone");
    app.people = Some(people);
    t.app = router(t.state.clone());
    (t, fake)
}

impl T {
    async fn follow(&self) {
        let p = self.state.people.as_ref().unwrap();
        p.follow(&self.state.jellyfin, &self.state.state).await.unwrap();
    }

    fn policy(&self, name: &str) -> Value {
        self.jf.lock().unwrap().user(name)["Policy"].clone()
    }
}

#[tokio::test]
async fn porters_people_get_a_limited_account() {
    let (t, dir) = with_people().await;
    assert_eq!(t.login("ana", "wrong", OUTSIDE).await.status, 401);
    assert!(t.jf.lock().unwrap().made.is_empty(), "an account for a wrong password");
    let tok = t.login("Ana", "dir-ana", OUTSIDE).await.token();
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tok)).await, 204);
    let p = t.policy("ana");
    assert_eq!(p["EnabledFolders"], json!(["f1"]));
    assert_eq!(
        (&p["EnableAllFolders"], &p["IsAdministrator"], &p["Other"]),
        (&json!(false), &json!(false), &json!(7))
    );
    assert_eq!(p["EnableContentDownloading"], true);
    t.login("gus", "dir-gus", OUTSIDE).await.token();
    assert_eq!(t.policy("gus")["EnableContentDownloading"], false);
    // In two groups: what both open, and nothing else.
    dir.with("eva", "dir-eva", &["active", "jellyfin-1", "jellyfin-2"]);
    t.login("eva", "dir-eva", OUTSIDE).await.token();
    assert_eq!(t.policy("eva")["EnabledFolders"].as_array().unwrap().len(), 2);
    // The second time: the same account.
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    assert_eq!(t.jf.lock().unwrap().made.len(), 3);
    // Without Jellyfin's group, or unknown: as before.
    t.login("carol", "pw-carol", OUTSIDE).await.token();
    assert_eq!(t.login("carol", "dir-carol", OUTSIDE).await.status, 401);
    // Porter away: they are told so, the others go on.
    dir.inner().down = true;
    assert_eq!(t.login("ana", "dir-ana", OUTSIDE).await.status, 502);
    t.login("carol", "pw-carol", OUTSIDE).await.token();
}

#[tokio::test]
async fn a_porter_name_never_takes_over_a_jellyfin_account() {
    let (t, dir) = with_people().await;
    for n in ["bob", "alice", "root", "carol"] {
        dir.with(n, "mine", &["active", "jellyfin-1"]);
    }
    // bob and alice are listed: their own rules. root and carol are only names in Jellyfin.
    for n in ["bob", "alice", "root", "carol"] {
        assert_eq!(t.login(n, "mine", HOME).await.status, 401, "{n}");
    }
    assert!(t.jf.lock().unwrap().made.is_empty());
    // Nor by way of porter, which knows only its own name.
    let p = t.state.people.as_ref().unwrap();
    for n in ["bob", "alice", "root", "carol"] {
        let e = p.known(&t.state.jellyfin, &t.state.state, n).await.unwrap();
        assert!(!matches!(e, crate::people::Entry::Welcome(_)), "{n}");
    }
    // And carol is not locked out by somebody taking her name.
    t.login("carol", "pw-carol", OUTSIDE).await.token();
}

/// Jellyfin may let people change their name there: it is still the same account, and the new name opens nothing.
#[tokio::test]
async fn a_name_changed_in_jellyfin() {
    let (t, dir) = with_people().await;
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    let id = {
        let mut jf = t.jf.lock().unwrap();
        let (id, m) = jf.made.iter_mut().next().unwrap();
        m.0 = "nova".into();
        id.clone()
    };
    t.follow().await;
    let tok = t.login("ana", "dir-ana", OUTSIDE).await.token();
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tok)).await, 204);
    assert_eq!(t.jf.lock().unwrap().made.len(), 1, "no second account");
    assert_eq!(t.login("nova", "dir-ana", OUTSIDE).await.status, 401);
    // Somebody who has that name at porter does not get their account.
    dir.with("nova", "dir-nova", &["active", "jellyfin-1"]);
    assert_eq!(t.login("nova", "dir-nova", OUTSIDE).await.status, 401);
    // And pausing still finds it.
    dir.with("ana", "dir-ana", &["jellyfin-1"]);
    t.follow().await;
    assert_eq!(t.policy("nova")["IsDisabled"], true);
    assert_eq!(t.jf.lock().unwrap().made.keys().collect::<Vec<_>>(), [&id]);
}

#[tokio::test]
async fn a_new_account_without_its_limits_is_taken_back() {
    let (t, _) = with_people().await;
    t.jf.lock().unwrap().no_policy = true;
    assert_eq!(t.login("ana", "dir-ana", OUTSIDE).await.status, 502);
    assert!(t.jf.lock().unwrap().made.is_empty());
    t.jf.lock().unwrap().no_policy = false;
    t.login("ana", "dir-ana", OUTSIDE).await.token();
}

/// Neither limited nor taken back: nobody gets in with it until its limits are set.
#[tokio::test]
async fn an_unfinished_account_opens_nothing() {
    let (t, _) = with_people().await;
    let broken = |is| {
        let mut f = t.jf.lock().unwrap();
        (f.no_policy, f.no_delete) = (is, is);
    };
    broken(true);
    for _ in 0..2 {
        assert_eq!(t.login("ana", "dir-ana", OUTSIDE).await.status, 502);
    }
    assert_eq!(t.jf.lock().unwrap().made.len(), 1);
    broken(false);
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    let f = t.jf.lock().unwrap();
    let (_, (_, policy)) = f.made.iter().next().unwrap();
    assert_eq!((f.made.len(), &policy["EnableAllFolders"]), (1, &json!(false)));
}

#[tokio::test]
async fn pausing_in_porter_ends_it_here() {
    let (t, dir) = with_people().await;
    let tok = t.login("ana", "dir-ana", OUTSIDE).await.token();
    let set = |g: &[&str]| dir.with("ana", "dir-ana", g);
    set(&["jellyfin-1"]);
    // A new sign-in at once, open ones at the next look.
    assert_eq!(t.login("ana", "dir-ana", OUTSIDE).await.status, 401);
    t.follow().await;
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tok)).await, 401);
    assert_eq!(t.code("GET", "/Videos/9/stream", OUTSIDE, None).await, 401);
    assert_eq!(t.policy("ana")["IsDisabled"], true);
    set(&["jellyfin-1", "active"]);
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    // Disabled in Jellyfin by hand: stays so.
    let id = t.jf.lock().unwrap().made.keys().next().unwrap().clone();
    t.jf.lock().unwrap().made.get_mut(&id).unwrap().1["IsDisabled"] = true.into();
    t.follow().await;
    assert_eq!(t.login("ana", "dir-ana", OUTSIDE).await.status, 401);
    // A silent porter pauses nobody. One that names nobody does: the last one was removed.
    t.jf.lock().unwrap().made.get_mut(&id).unwrap().1["IsDisabled"] = false.into();
    dir.inner().people.clear();
    t.follow().await;
    assert_eq!(t.policy("ana")["IsDisabled"], true);
}

#[tokio::test]
async fn a_guest_has_three_devices() {
    let (t, dir) = with_people().await;
    let mut toks = Vec::new();
    for n in 0..4 {
        let dev = DEVICE.replace("d1", &format!("dev{n}"));
        let body = json!({ "Username": "gus", "Pw": "dir-gus" }).to_string();
        let h = [("authorization", dev.as_str())];
        let r = t.send("POST", "/Users/AuthenticateByName", OUTSIDE, &h, body).await;
        toks.push(r.token());
    }
    let mut ok = 0;
    for tok in &toks {
        ok += u32::from(t.code("GET", "/Items", OUTSIDE, Some(tok)).await == 204);
    }
    assert_eq!(ok, 3);
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&toks[3])).await, 204);
    // Each was new; signing in again on one of them is not.
    let body = json!({ "Username": "gus", "Pw": "dir-gus" }).to_string();
    let dev = DEVICE.replace("d1", "dev3");
    let h = [("authorization", dev.as_str())];
    t.send("POST", "/Users/AuthenticateByName", OUTSIDE, &h, body)
        .await
        .token();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(dir.inner().new_devices, ["gus"; 4]);
    assert_eq!(dir.inner().known, [false, true, true, true, true], "the address, then");
}

#[tokio::test]
async fn guessing_is_stopped() {
    let t = setup(&[]).await;
    for _ in 0..20 {
        assert_eq!(t.login("carol", "nope", OUTSIDE).await.status, 401);
    }
    assert_eq!(t.login("carol", "pw-carol", OUTSIDE).await.status, 429);
    t.login("carol", "pw-carol", HOME).await.token();
    // All at once: no more than the limit are tried.
    let t = Arc::new(t);
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..60 {
        let t = t.clone();
        all.spawn(async move { t.login("bob", "nope", "203.0.113.99").await.status });
    }
    let tried = all.join_all().await.iter().filter(|s| **s == 401).count();
    assert_eq!(tried, 20);
    let r = t.send("GET", "/Users/Public", OUTSIDE, &[], String::new()).await;
    assert_eq!(r.json(), json!([]));
}

#[tokio::test]
async fn one_request_cannot_make_the_gate_ask_hundreds_of_times() {
    let t = setup(&[
        ("adopt_existing = false", "adopt_existing = true"),
        ("enforce = true", "enforce = false"),
    ])
    .await;
    let many = (0..300).map(|n| format!("apikey={n}&")).collect::<String>();
    let uri = format!("/web/main.js?{many}");
    assert_eq!(t.code("GET", &uri, OUTSIDE, None).await, 204);
    assert_eq!(t.jf.lock().unwrap().lookups, 0);
}

#[tokio::test]
async fn text_that_is_not_ascii_is_read() {
    let t = setup(&[]).await;
    let tok = t.login("bob", "pw-bob", OUTSIDE).await.token();
    let phone = format!("MediaBrowser Device=\"Móvil\", Token=\"{tok}\"");
    let both = |other: &str| format!("MediaBrowser Device=\"é\", Token=\"{other}\"");
    let ask = |auth: String, extra: Option<String>| {
        let t = &t;
        async move {
            let mut h = vec![("authorization", auth.as_str())];
            h.extend(extra.as_deref().map(|e| ("x-emby-token", e)));
            t.ask("GET", "/Persons/José", OUTSIDE, &h).await.status
        }
    };
    assert_eq!(ask(phone, None).await, 204);
    // A stolen key beside it is seen as well.
    assert_eq!(ask(both(KEY), Some(tok)).await, 401);
}

#[tokio::test]
async fn a_space_does_not_get_around_a_rule() {
    let (mut t, _dir) = with_people().await;
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    t.app = axum::Router::new();
    // The sign-in still has something to write down.
    while Arc::strong_count(&t.state) > 1 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let app = Arc::get_mut(&mut t.state).expect("the router is gone");
    app.cfg.accounts.push(crate::config::Account {
        person: "ana".into(),
        jellyfin: "ana".into(),
        password: crate::config::Password::Never,
    });
    t.app = router(t.state.clone());
    for name in ["ana", " ana", "ana ", "\tANA"] {
        assert_eq!(t.login(name, "dir-ana", OUTSIDE).await.status, 401, "{name:?}");
    }
}

#[tokio::test]
async fn signing_in_never_passes_as_an_ordinary_request() {
    let t = setup(&[]).await;
    for path in ["/emby/Users/AuthenticateByName", "/users/authenticatewithquickconnect"] {
        assert_eq!(t.code("POST", path, OUTSIDE, None).await, 403, "{path}");
    }
}

#[tokio::test]
async fn libraries_follow_the_groups() {
    let (t, dir) = with_people().await;
    dir.with("eva", "dir-eva", &["active", "jellyfin-1", "jellyfin-2"]);
    t.login("eva", "dir-eva", OUTSIDE).await.token();
    assert_eq!(t.policy("eva")["EnabledFolders"].as_array().unwrap().len(), 2);
    dir.with("eva", "dir-eva", &["active", "jellyfin-2"]);
    t.follow().await;
    assert_eq!(t.policy("eva")["EnabledFolders"], json!(["p1"]));
}

/// Jellyfin made the account and the answer was lost: ours all the same, and limited before anybody gets in.
#[tokio::test]
async fn an_account_whose_making_was_not_answered() {
    let (t, _) = with_people().await;
    t.jf.lock().unwrap().answer_lost = true;
    assert_eq!(t.login("ana", "dir-ana", OUTSIDE).await.status, 502);
    assert_eq!(t.policy("ana")["EnableAllFolders"], true);
    t.jf.lock().unwrap().answer_lost = false;
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    assert_eq!(t.jf.lock().unwrap().made.len(), 1);
    assert_eq!(t.policy("ana")["EnableAllFolders"], false);
}

#[tokio::test]
async fn signed_out_everywhere_reaches_jellyfin() {
    let (t, dir) = with_people().await;
    let out = |at| dir.inner().people.get_mut("ana").unwrap().0.out_at = at;
    let tok = t.login("ana", "dir-ana", OUTSIDE).await.token();
    out(100);
    t.follow().await;
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tok)).await, 401);
    assert_eq!(t.policy("ana")["IsDisabled"], false, "they may come back");
    let tok = t.login("ana", "dir-ana", OUTSIDE).await.token();
    t.follow().await;
    assert_eq!(
        t.code("GET", "/Items", OUTSIDE, Some(&tok)).await,
        204,
        "once is enough"
    );
    // Back before the next look: that must not end the new one.
    out(200);
    let tok = t.login("ana", "dir-ana", OUTSIDE).await.token();
    t.follow().await;
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tok)).await, 204);
}

#[tokio::test]
async fn a_good_password_an_app_gave_up_on_is_no_wrong_try() {
    let t = setup(&[]).await;
    t.jf.lock().unwrap().trouble = Trouble::Slow;
    for _ in 0..12 {
        let asked = t.login("bob", "pw-bob", HOME);
        let gave_up = tokio::time::timeout(std::time::Duration::from_millis(5), asked).await;
        assert!(gave_up.is_err());
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    t.jf.lock().unwrap().trouble = Trouble::None;
    assert_eq!(t.login("bob", "pw-bob", HOME).await.status, 200);
}

#[tokio::test]
async fn a_code_from_before_a_sign_out_everywhere_is_dead() {
    let (t, dir) = with_people().await;
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    let now = crate::unix_now();
    let code = || t.state.codes.new_for("ana", now);
    t.login("ana", &code(), OUTSIDE).await.token();
    let stolen = code();
    dir.inner().people.get_mut("ana").unwrap().0.out_at = now;
    assert_eq!(t.login("ana", &stolen, OUTSIDE).await.status, 401);
    // Also when the gate heard of it before the code was typed.
    let stolen = code();
    t.follow().await;
    assert_eq!(t.login("ana", &stolen, OUTSIDE).await.status, 401);
    let new = t.state.codes.new_for("ana", now + 1);
    t.login("ana", &new, OUTSIDE).await.token();
    let kept = t.state.codes.new_for("ana", now + 1);
    dir.inner().people.get_mut("ana").unwrap().0.active = false;
    assert_eq!(t.login("ana", &kept, OUTSIDE).await.status, 401, "paused");
}

/// The owner gives somebody the Jellyfin account they had: linked when they exist at porter, limited, and
/// closed to its old password.
#[tokio::test]
async fn an_account_from_before_is_linked() {
    let (t, dir) = with_people().await;
    let policy = json!({ "IsAdministrator": false, "IsDisabled": false, "EnableAllFolders": true, "Other": 7,
        "EnableContentDeletionFromFolders": ["f1"], "EnableLiveTvManagement": true, "EnableCollectionManagement": true,
        "EnableSubtitleManagement": true, "EnableLyricManagement": true, "EnableRemoteControlOfOtherUsers": true,
        "EnableSharedDeviceControl": true });
    t.jf.lock().unwrap().made.insert("0d".into(), ("dora".into(), policy));
    t.login("dora", "pw-dora", OUTSIDE).await.token();
    let known = |name: &str, account: &str| {
        dir.with(name, "dir", &["active", "jellyfin-1"]);
        dir.inner().people.get_mut(name).unwrap().0.known_as = Some(account.into());
    };
    known("cleo", "Dora");
    t.follow().await;
    assert_eq!(
        t.policy("dora"),
        json!({ "IsAdministrator": false, "IsDisabled": false, "EnableAllFolders": false, "Other": 7, "EnabledFolders": ["f1"],
            "EnableContentDeletion": false, "EnableContentDownloading": true,
            "EnableContentDeletionFromFolders": [], "EnableLiveTvManagement": false, "EnableCollectionManagement": false,
            "EnableSubtitleManagement": false, "EnableLyricManagement": false, "EnableRemoteControlOfOtherUsers": false,
            "EnableSharedDeviceControl": false })
    );
    assert_eq!(t.login("dora", "pw-dora", OUTSIDE).await.status, 401, "past porter");
    // However it is spelled: the fake reads a long s as an s, as some comparisons do.
    assert_eq!(
        t.login("ſdora", "pw-dora", OUTSIDE).await.status,
        401,
        "in another spelling"
    );
    let tok = t.login("cleo", "dir", OUTSIDE).await.token();
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tok)).await, 204);
    assert_eq!(t.jf.lock().unwrap().made.len(), 1, "no second account");
    // Not an administrator's, one of the configuration, one somebody has already, or none.
    for (i, account) in ["root", "bob", "dora", "nobody"].iter().enumerate() {
        let name = format!("eve{i}");
        known(&name, account);
        t.follow().await;
        assert_eq!(t.login(&name, "dir", OUTSIDE).await.status, 401, "{account}");
    }
    assert_eq!(t.jf.lock().unwrap().made.len(), 1);
}

/// The administrators of the configuration are in the groups of the libraries too: nothing changes for them.
#[tokio::test]
async fn a_listed_administrator_stays_one() {
    log();
    let (t, dir) = with_people().await;
    for name in ["alice", "bob"] {
        dir.with(name, "dir", &["active", "jellyfin-1", "jellyfin-2"]);
        // Even if porter had one chosen for them.
        dir.inner().people.get_mut(name).unwrap().0.known_as = Some("carol".into());
    }
    let before = t.jf.lock().unwrap().user("alice");
    for _ in 0..2 {
        t.follow().await;
    }
    let code = t.state.codes.new_for("alice", crate::unix_now());
    let tok = t.login("alice", &code, OUTSIDE).await.token();
    t.follow().await;
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tok)).await, 204);
    t.login("bob", "pw-bob", HOME).await.token();
    let jf = t.jf.lock().unwrap();
    assert_eq!(jf.user("alice"), before);
    assert!(
        jf.made.is_empty() && jf.disabled.is_empty(),
        "no account made or changed"
    );
    drop(jf);
    let people = t.state.people.as_ref().unwrap();
    for name in ["alice", "bob"] {
        assert_eq!(people.account_of(name), None, "no link");
    }
    let said = log();
    assert!(!said.contains("not linked") && !said.contains("ERROR"), "{said}");
}

/// Porter hears who has an account already, also one the configuration gives them: nobody chooses for those.
#[tokio::test]
async fn porter_hears_who_has_an_account() {
    let (t, dir) = with_people().await;
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    t.follow().await;
    let said = dir.inner().said.clone();
    for (name, there) in [("ana", "ana"), ("bob", "bob"), ("alice", "Alice")] {
        assert_eq!(said.has.get(name).map(|n| &n[..]), Some(there), "{said:?}");
        assert!(!said.free.contains(&there.to_string()), "{said:?}");
    }
    assert!(!said.has.contains_key("gus"), "none yet: {said:?}");
}

/// Before signing in, everything is answered here: Jellyfin sees nothing of what a stranger sends.
#[tokio::test]
async fn a_stranger_never_reaches_jellyfin() {
    let t = setup(&[]).await;
    let evil = [
        (
            "authorization",
            "MediaBrowser Client=\"<x>\", DeviceId=\"1\", Token=\"evil\"",
        ),
        ("x-evil", "evil"),
        ("cookie", "evil=1"),
    ];
    let ask = |method: &'static str, path: &'static str| t.send(method, path, OUTSIDE, &evil, "evil".into());
    for path in [
        "/System/Info/Public?evil=1",
        "/emby/system/info/public",
        "//System//Info/Publi%63",
    ] {
        let r = ask("GET", path).await;
        assert_eq!(
            (r.status.as_u16(), &r.json()["Version"]),
            (200, &json!("12.4.0")),
            "{path}"
        );
        assert!(!r.json().to_string().contains("8096"), "its inner address");
    }
    assert_eq!(t.jf.lock().unwrap().seen.len(), 1, "one copy for all");
    let r = ask("GET", "/QuickConnect/Connect?evil=1&Secret=abc123").await;
    assert_eq!((r.status.as_u16(), &r.json()["Authenticated"]), (200, &json!(false)));
    for path in [
        "/QuickConnect/Connect",
        "/QuickConnect/Connect?secret=a%26b",
        "/QuickConnect/Connect?secret=../x",
    ] {
        assert_eq!(ask("GET", path).await.status, 404, "{path}");
    }
    let seen = t.jf.lock().unwrap().seen.join(" ");
    assert!(
        !seen.contains("evil") && !seen.contains("<x>") && seen.contains("%3Cx%3E"),
        "{seen}"
    );
    assert!(ask("GET", "/GetUtcTime").await.json()["RequestReceptionTime"].is_string());
    // A code can be had, but not without end.
    let mut codes = 0;
    while ask("POST", "/QuickConnect/Initiate").await.status == 200 {
        codes += 1;
        assert!(codes < 100);
    }
    assert_eq!(codes, 30);
}

#[tokio::test]
async fn jellyfin_away_is_said_at_once() {
    let t = setup(&[]).await;
    t.jf.lock().unwrap().trouble = Trouble::Starting;
    for _ in 0..5 {
        let r = t.send("GET", "/System/Info/Public", OUTSIDE, &[], String::new()).await;
        assert_eq!(r.status, 502);
    }
    assert_eq!(t.jf.lock().unwrap().seen.len(), 1, "not asked again and again");
}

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

/// Any page can have its visitor's browser send a sign-in: that must not get their address banned.
#[tokio::test]
async fn another_page_cannot_get_a_visitor_banned() {
    let t = setup(&[]).await;
    log();
    let body = |pw: &str| json!({ "Username": "bob", "Pw": pw }).to_string();
    let ours = t.state.cfg.public_origin.clone();
    let evil = "https://evil.example";
    let at = "/Users/AuthenticateByName";
    for _ in 0..30 {
        for h in [
            &[("origin", evil), ("sec-fetch-site", "cross-site")][..],
            &[("origin", evil)],
            &[("origin", ours.as_str()), ("sec-fetch-site", "same-site")],
        ] {
            assert_eq!(t.send("POST", at, OUTSIDE, h, body("guess")).await.status, 403);
        }
    }
    let count = || log().matches("sign-in refused").count();
    assert_eq!(count(), 0);
    // An app in a television's own page: it may sign in, and a mistake is not counted for a ban.
    let tv = [("origin", "null"), ("sec-fetch-site", "cross-site")];
    assert_eq!(t.send("POST", at, OUTSIDE, &tv, body("guess")).await.status, 401);
    assert_eq!(count(), 0);
    assert_eq!(t.send("POST", at, OUTSIDE, &tv, body("pw-bob")).await.status, 200);
    let web = [("origin", ours.as_str()), ("sec-fetch-site", "same-origin")];
    for h in [&[][..], &web] {
        assert_eq!(t.send("POST", at, OUTSIDE, h, body("guess")).await.status, 401);
        assert_eq!(count(), 1);
        assert_eq!(
            t.send("POST", at, OUTSIDE, h, body("pw-bob")).await.status,
            200,
            "no try was used up"
        );
    }
}

/// From many places at one account: they are stopped, and nobody who was here before is.
#[tokio::test]
async fn strangers_cannot_lock_an_administrator_out() {
    let t = setup(&[]).await;
    let tok = t.login("root", "pw-root", HOME).await.token();
    assert_eq!(t.code("GET", "/Users/Me", HOME, Some(&tok)).await, 204);
    let try_it = async |name: &str, pw: &str, from: &str, device: &str| {
        let body = json!({ "Username": name, "Pw": pw }).to_string();
        let dev = DEVICE.replace("d1", device);
        let h = [("authorization", dev.as_str())];
        let r = t.send("POST", "/Users/AuthenticateByName", from, &h, body).await;
        r.status.as_u16()
    };
    for name in ["root", "alice", "carol"] {
        let mut tried = 0;
        log();
        for n in 0..60 {
            let from = format!("2001:db8:{n:x}::1");
            tried += u32::from(try_it(name, "guess", &from, &format!("x{n}")).await == 401);
        }
        assert_eq!(tried, 30, "{name}");
        assert_eq!(
            log().matches("sign-in refused").count(),
            30,
            "a full account is no reason for a ban"
        );
    }
    assert_eq!(try_it("carol", "pw-carol", "198.51.100.9", "new").await, 429);
    // Whoever was here before: the same device, or a new one at the same address.
    assert_eq!(try_it("root", "pw-root", HOME, "d1").await, 200);
    assert_eq!(try_it("root", "pw-root", HOME, "new").await, 200);
    // And from anywhere, a code made in the browser.
    let code = t.state.codes.new_for("alice", crate::unix_now());
    assert_eq!(try_it("alice", &code, "198.51.100.9", "new").await, 200);
}

/// A code is right even while the account's tries are used up: so guessing at one must count, or it has no end.
#[tokio::test]
async fn codes_are_not_guessed_without_end() {
    let (t, dir) = with_people().await;
    let try_it = async |name: &str, pw: &str, from: &str| {
        let body = json!({ "Username": name, "Pw": pw }).to_string();
        let dev = DEVICE.replace("d1", "never-seen");
        let h = [("authorization", dev.as_str())];
        let r = t.send("POST", "/Users/AuthenticateByName", from, &h, body).await;
        r.status.as_u16()
    };
    let code = |name: &str| t.state.codes.new_for(name, crate::unix_now());
    for n in 0..30 {
        assert_eq!(try_it("alice", "guess", &format!("2001:db8:{n:x}::1")).await, 401);
    }
    // No code to guess at: an honest try that could not be made costs the address nothing.
    for _ in 0..50 {
        assert_eq!(try_it("alice", "pw-alice", "198.51.100.9").await, 429);
    }
    assert_eq!(try_it("carol", "pw-carol", "198.51.100.9").await, 200);
    // One address: 20 guesses, and then the right one is too late, there only.
    let good = code("alice");
    for _ in 0..500 {
        assert_eq!(try_it("alice", "WRONGONE", "198.51.100.9").await, 429);
    }
    assert_eq!(try_it("alice", &good, "198.51.100.9").await, 429);
    assert_eq!(try_it("alice", &good, "198.51.100.10").await, 200);
    // While porter does not answer, passwords cannot be tried either, but codes can.
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    let good = code("ana");
    dir.inner().down = true;
    for n in 0..25 {
        let want = if n < 20 { 502 } else { 429 };
        assert_eq!(try_it("ana", "WRONGONE", "198.51.100.11").await, want, "{n}");
    }
    dir.inner().down = false;
    assert_eq!(try_it("ana", &good, "198.51.100.11").await, 429);
    assert_eq!(try_it("ana", &good, "198.51.100.12").await, 200);
}

/// Archived: locked, with everything kept. Then deleted, by the id of the account that was theirs.
#[tokio::test]
async fn the_removed_are_locked_or_deleted() {
    use inside::How::{Archive, Delete};
    let (t, dir) = with_people().await;
    let there = |name: &str| t.jf.lock().unwrap().made.values().any(|m| m.0 == name);
    let tok = t.login("ana", "dir-ana", OUTSIDE).await.token();
    dir.remove("ana", Archive);
    t.follow().await;
    assert_eq!(t.policy("ana")["IsDisabled"], true);
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tok)).await, 401);
    assert_eq!(dir.heard(), [(true, String::new())]);
    // Jellyfin does not do it: said, and tried again.
    dir.remove("ana", Delete);
    t.jf.lock().unwrap().no_delete = true;
    t.follow().await;
    let heard = dir.heard();
    assert!(there("ana") && !heard[0].0 && heard[0].1.contains("500"), "{heard:?}");
    t.jf.lock().unwrap().no_delete = false;
    // A list without anybody is a mistake of Jellyfin's, and no proof that the account is gone.
    t.jf.lock().unwrap().empty = true;
    let people = t.state.people.as_ref().unwrap();
    assert!(people.follow(&t.state.jellyfin, &t.state.state).await.is_err());
    assert!(dir.heard().iter().all(|h| !h.0));
    t.jf.lock().unwrap().empty = false;
    assert_eq!(
        t.state.people.as_ref().unwrap().account_of("ana").as_deref(),
        Some("ana")
    );
    // Done, but porter did not hear it.
    dir.inner().deaf = true;
    t.follow().await;
    assert!(!there("ana") && dir.heard().is_empty());
    // Somebody else has that name in Jellyfin by the time it is said again.
    let policy = json!({ "IsAdministrator": false, "IsDisabled": false });
    t.jf.lock().unwrap().made.insert("0a".into(), ("ana".into(), policy));
    t.follow().await;
    assert_eq!(dir.heard(), [(true, "no account of theirs there".into())]);
    assert!(there("ana"), "never by name");
    // gus: deleted in Jellyfin, and the gate stopped before it forgot whose it was.
    t.login("gus", "dir-gus", OUTSIDE).await.token();
    t.jf.lock().unwrap().made.retain(|_, m| m.0 != "gus");
    dir.remove("gus", Delete);
    t.follow().await;
    assert_eq!(dir.heard(), [(true, "the account was gone already".into())]);
    assert_eq!(t.state.people.as_ref().unwrap().account_of("gus"), None);
}

#[tokio::test]
async fn whose_account_is_never_deleted() {
    use inside::How::Delete;
    let (t, dir) = with_people().await;
    // One of the configuration, one nobody linked.
    for (name, why) in [("bob", "configuration"), ("carol", "no account of theirs")] {
        dir.remove(name, Delete);
        t.follow().await;
        assert!(dir.heard()[0].1.contains(why), "{name}");
        dir.inner().gone.clear();
    }
    // Made an administrator in Jellyfin since.
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    let admin = |yes: bool| {
        let mut jf = t.jf.lock().unwrap();
        jf.made.values_mut().find(|m| m.0 == "ana").unwrap().1["IsAdministrator"] = yes.into();
    };
    admin(true);
    dir.remove("ana", Delete);
    t.follow().await;
    let heard = dir.heard();
    assert!(!heard[0].0 && heard[0].1.contains("administrator"), "{heard:?}");
    assert_eq!(t.jf.lock().unwrap().made.len(), 1);
    admin(false);
    t.follow().await;
    assert!(dir.heard()[0].0 && t.jf.lock().unwrap().made.is_empty());
    // There before them, and porter, which asks the owner about that, does not know.
    let policy = json!({ "IsAdministrator": false, "IsDisabled": false });
    t.jf.lock().unwrap().made.insert("0d".into(), ("dora".into(), policy));
    dir.with("cleo", "dir", &["active", "jellyfin-1"]);
    dir.inner().people.get_mut("cleo").unwrap().0.known_as = Some("dora".into());
    t.follow().await;
    dir.remove("cleo", Delete);
    let known = dir.inner().gone[0].known_as.take();
    t.follow().await;
    let heard = dir.heard();
    assert!(!heard[0].0 && heard[0].1.contains("before"), "{heard:?}");
    dir.inner().gone[0].known_as = known;
    t.follow().await;
    assert!(dir.heard()[0].0 && t.jf.lock().unwrap().made.is_empty());
}

/// An administrator's account is not touched, but what came through the gate ends, and the owner hears why the rest did not.
#[tokio::test]
async fn an_administrator_since_is_signed_out_here() {
    let (t, dir) = with_people().await;
    let tok = t.login("ana", "dir-ana", OUTSIDE).await.token();
    let policy = |t: &T| t.policy("ana");
    t.jf.lock().unwrap().made.values_mut().next().unwrap().1["IsAdministrator"] = true.into();
    let people = t.state.people.as_ref().unwrap();
    t.follow().await;
    assert!(people.news().is_empty(), "nothing wrong while they may");
    let before = policy(&t);
    dir.with("ana", "dir-ana", &["jellyfin-1"]);
    t.follow().await;
    assert_eq!(policy(&t), before);
    assert_eq!(t.code("GET", "/Items", OUTSIDE, Some(&tok)).await, 401);
    let news = people.news();
    assert!(
        news.len() == 1 && news[0].starts_with("ana: ") && news[0].contains("administrator"),
        "{news:?}"
    );
    t.follow().await;
    assert!(people.news().is_empty(), "once");
}

/// A name in the configuration that Jellyfin does not have (any more) must not keep anybody in the other libraries.
#[tokio::test]
async fn a_library_that_is_missing() {
    let (mut t, dir) = with_people().await;
    t.app = axum::Router::new();
    let people = Arc::get_mut(&mut t.state).unwrap().people.as_mut().unwrap();
    for (group, all) in [
        ("two", &["Films", "Private", "Gone"][..]),
        ("one", &["Films", "Gone"]),
        ("none", &["Gone"]),
    ] {
        let all = all.iter().map(|l| (*l).to_string()).collect();
        people.cfg.groups.insert(group.into(), all);
    }
    t.app = router(t.state.clone());
    // The first time with those that are there.
    dir.with("ana", "dir-ana", &["active", "two"]);
    t.login("ana", "dir-ana", OUTSIDE).await.token();
    assert_eq!(t.policy("ana")["EnabledFolders"], json!(["f1", "p1"]));
    dir.with("ana", "dir-ana", &["active", "one"]);
    for told in [1, 0] {
        t.follow().await;
        assert_eq!(
            t.policy("ana")["EnabledFolders"],
            json!(["f1"]),
            "taken away all the same"
        );
        assert_eq!(t.state.people.as_ref().unwrap().news().len(), told);
    }
    // With none of theirs, no account.
    dir.with("eva", "dir-eva", &["active", "none"]);
    assert_eq!(t.login("eva", "dir-eva", OUTSIDE).await.status, 502);
    assert_eq!(t.jf.lock().unwrap().made.len(), 1);
}
