// SPDX-License-Identifier: AGPL-3.0-or-later
//! Apps: with a token, through OpenID Connect, by themselves, and porter's own helpers.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::*;

#[tokio::test]
async fn whom_tokens_are_not_for_sees_nothing_of_them() {
    let mut cfg = example();
    cfg.tokens_for = vec!["admin".into(), "user".into()];
    let p = porter_with(cfg).await;
    for (name, may) in [("ana", true), ("bob", false)] {
        let mut b = p.browser(HOME);
        b.sign_in(name, "right password", "").await;
        assert_eq!(b.see("/me").await.body.contains("/tokens"), may, "{name}");
        p.sql("UPDATE sessions SET second_at = first_at").await;
        let seen = if may { 200 } else { 404 };
        assert_eq!(b.see("/tokens").await.status, seen, "{name}");
        assert_eq!(b.see("/tokens/new").await.status, seen, "{name}");
        let form = [("name", "Phone"), ("hosts", "photos.example.org"), ("days", "30")];
        let made = b.send("/me", "/tokens/new", &form).await;
        assert_eq!(made.body.contains("lk_"), may, "{name}");
    }
}

/// Decided when a token is used: without such a group it opens nothing, and with one again it does.
#[tokio::test]
async fn a_token_works_only_while_tokens_are_for_its_owner() {
    let mut cfg = example();
    cfg.tokens_for = vec!["series".into()];
    let p = porter_with(cfg).await;
    p.sql("INSERT INTO groups (person, name) VALUES ('a1', 'series')").await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    p.sql("UPDATE sessions SET second_at = first_at").await;
    let form = [("name", "Phone"), ("hosts", "photos.example.org"), ("days", "30")];
    let made = b.send("/tokens/new", "/tokens/new", &form).await.body;
    let token = made[made.find("lk_").unwrap()..].split('"').next().unwrap().to_string();
    let ask = || {
        let r = Request::builder()
            .uri("/tokens/_/verify")
            .header("x-real-ip", AWAY)
            .header("x-latchkey-token", &token)
            .header("x-original-url", "https://photos.example.org/")
            .header("x-original-method", "GET");
        p.send(r, String::new())
    };
    assert_eq!(ask().await.status, 204);
    log();
    p.sql("DELETE FROM groups WHERE person = 'a1' AND name = 'series'")
        .await;
    assert_eq!(b.open("https://photos.example.org/").await.status, 200, "ana still may");
    assert_eq!(ask().await.status, 403, "the token does not");
    let said = log();
    assert!(
        said.contains("tokens are not for") && !said.contains("token refused"),
        "nothing to ban an address for: {said}"
    );
    p.sql("INSERT INTO groups (person, name) VALUES ('a1', 'series')").await;
    assert_eq!(ask().await.status, 204, "back in the group");
}

#[tokio::test]
async fn an_app_with_a_token() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    assert_eq!(
        b.see("/tokens/new").await.to,
        "/second?rd=https%3A//auth.example.org/tokens",
        "a token stands for both factors"
    );
    p.sql("UPDATE sessions SET second_at = first_at").await;
    let form = |host: &'static str| {
        vec![
            ("name", "Phone"),
            ("hosts", host),
            ("paths", "/dav/"),
            ("days", "30"),
            ("read_only", "1"),
        ]
    };
    let g = b.send("/tokens/new", "/tokens/new", &form("router.example.org")).await;
    assert!(g.status == 403 && !g.body.contains("lk_"), "not a site ana may open");
    let made = b
        .send("/tokens/new", "/tokens/new", &form("photos.example.org"))
        .await
        .body;
    let token = made[made.find("lk_").unwrap()..].split('"').next().unwrap().to_string();
    assert!(!b.see("/tokens").await.body.contains(&token));

    let ask = |url: &'static str, method: &'static str| {
        let r = Request::builder()
            .uri("/tokens/_/verify")
            .header("x-real-ip", AWAY)
            .header("x-latchkey-token", &token);
        p.send(
            r.header("x-original-url", url).header("x-original-method", method),
            String::new(),
        )
    };
    let good = "https://photos.example.org/dav/a?x=1";
    let g = ask(good, "GET").await;
    assert_eq!((g.status.as_u16(), &g.who[..]), (204, ""), "in, without saying who");
    assert_eq!(ask(good, "DELETE").await.status, 403);
    assert_eq!(
        ask("https://photos.example.org/dav/a?_method=DELETE", "GET")
            .await
            .status,
        403
    );
    assert_eq!(ask("https://photos.example.org/", "GET").await.status, 403);
    assert_eq!(ask("https://photos.example.org/dav/%2e%2e/", "GET").await.status, 403);
    assert_eq!(ask("https://open.example.org/dav/", "GET").await.status, 403);
    p.sql("DELETE FROM groups WHERE person = 'a1'").await;
    assert_eq!(ask(good, "GET").await.status, 403, "no more than ana may now");
    p.sql("UPDATE people SET state = 'paused' WHERE id = 'a1'").await;
    assert_eq!(ask(good, "GET").await.status, 401);
}

/// The page's own examples, sent as the programs they are for would send them.
#[tokio::test]
async fn every_way_the_page_shows_gets_in() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    p.sql("UPDATE sessions SET second_at = first_at").await;
    for basic in [true, false] {
        let mut form = vec![
            ("name", "Phone"),
            ("hosts", "photos.example.org"),
            ("paths", "/dav/"),
            ("days", "30"),
        ];
        if basic {
            form.push(("basic", "1"));
        }
        let page = b.send("/tokens/new", "/tokens/new", &form).await.body;
        let token = page[page.find("lk_").unwrap()..].split('"').next().unwrap();
        let w = web::tokens::ways("photos.example.org", "/dav/", token);

        let header = |s: &str| s.split_once(": ").map(|(k, v)| (k.to_string(), v.to_string())).unwrap();
        let password = |s: &str| ("Authorization".to_string(), format!("Basic {}", STANDARD.encode(s)));
        let quoted = |s: &str, n: usize| s.split('\'').nth(n).unwrap().to_string();
        let (pair, at) = w.address.strip_prefix("https://").unwrap().split_once('@').unwrap();
        let url = quoted(&w.curl_header, 3);
        for (shown, (name, value), url, as_password) in [
            (&w.header, header(&w.header), url.clone(), false),
            (&w.curl_header, header(&quoted(&w.curl_header, 1)), url, false),
            (
                &w.curl_password,
                password(&quoted(&w.curl_password, 1)),
                quoted(&w.curl_password, 3),
                true,
            ),
            (&w.address, password(pair), format!("https://{at}"), true),
        ] {
            let works = basic || !as_password;
            assert_eq!(page.contains(shown.as_str()), works, "{shown}");
            let r = Request::builder()
                .uri("/tokens/_/verify")
                .header("x-real-ip", AWAY)
                .header("x-original-url", url)
                .header("x-original-method", "GET")
                .header(name, value);
            let status = p.send(r, String::new()).await.status;
            assert_eq!(status, if works { 204 } else { 401 }, "{shown}");
        }
    }
}

#[tokio::test]
async fn an_app_from_the_start() {
    let p = with_apps().await;
    let mut b = p.browser(AWAY);
    let page = b.app("photos", "").await;
    let signin = b.see(&page).await.to;
    assert!(signin.starts_with("/signin?rd="), "{signin}");
    let asked = b.see(&signin).await.body;
    assert!(
        asked.contains("to open <strong>photos</strong>"),
        "the app, not our own address: {asked}"
    );
    let rd = value(&asked, "rd");
    let own = b.see(&format!("/signin?rd={ORIGIN}/me")).await.body;
    assert!(!own.contains("to open"), "{own}");
    let back = b.sign_in("ana", "right password", &rd).await.to;
    assert_eq!(back, format!("{ORIGIN}{page}"));
    // One account: nothing to choose.
    let to = b.see(&page).await.to;
    assert!(
        to.starts_with(&format!("{BACK}?code=")) && to.contains("&state=st&iss=https%3A%2F%2Fauth.example.org"),
        "{to}"
    );
    let (status, got) = p.redeem("photos", &to).await;
    assert_eq!(status, 200);
    assert_eq!(p.whose(&got).await, "ana");
    assert_eq!(p.redeem("photos", &to).await.0, 400, "twice");

    for bad in ["&redirect_uri=https%3A%2F%2Fevil.net", "&client_id=photos"] {
        assert_eq!(b.see(&wish("photos", bad)).await.status, 400);
    }
    let g = b.see(&wish("nobody", "")).await;
    assert_eq!(
        (g.status.as_u16(), &g.to[..]),
        (400, ""),
        "an unknown app: sent nowhere"
    );
    assert_eq!(b.see("/app?ask=AAAA").await.status, 400);
    let again = b.app("photos", "&prompt=select_account").await;
    assert!(b.see(&again).await.body.contains("Used last time"));
    // One second later the proof is older than the request.
    p.sql("UPDATE sessions SET first_at = first_at - 1").await;
    let login = b.app("photos", "&prompt=login").await;
    assert!(b.see(&login).await.to.starts_with("/signin?rd="));
}

#[tokio::test]
async fn the_account_an_app_gets_is_the_one_picked() {
    let p = with_apps().await;
    let mut b = p.browser(HOME);
    b.sign_in("bob", "right password", "").await;
    b.sign_in("ana", "right password", "").await;
    b.sign_in("admin", "right password", "").await;
    p.sql("UPDATE sessions SET second_at = first_at").await;
    let page = b.app("photos", "").await;
    let shown = b.see(&page).await.body;
    assert!(shown.contains("<strong>photos</strong>") && shown.contains("May not open it"));
    let g = b.pick(&page, "ana", &[]).await;
    let (_, got) = p.redeem("photos", &g.to).await;
    assert_eq!(p.whose(&got).await, "ana");
    assert!(
        b.see("/me").await.body.contains("admin"),
        "the one in use elsewhere stays"
    );
    let quiet = b.see(&wish("photos", "&prompt=none")).await.to;
    let (_, got) = p.redeem("photos", &quiet).await;
    assert_eq!(p.whose(&got).await, "ana", "renewing quietly: the same as last time");

    // Bob may not; an account of another browser is not there at all.
    let bob = "SELECT id FROM sessions WHERE person = 'b2'";
    let bob = p
        .app
        .store
        .change(move |t| Ok(t.query_row(bob, [], |r| r.get::<_, String>(0))?))
        .await
        .unwrap();
    assert_eq!(b.pick_id(&page, &bob, &[]).await.status, 403);
    let mut other = p.browser(AWAY);
    other.sign_in("ana", "right password", "").await;
    let ana = "SELECT id FROM sessions WHERE person = 'a1' ORDER BY rowid LIMIT 1";
    let ana = p
        .app
        .store
        .change(move |t| Ok(t.query_row(ana, [], |r| r.get::<_, String>(0))?))
        .await
        .unwrap();
    let theirs = other.app("photos", "").await;
    assert_eq!(other.pick_id(&theirs, &ana, &[]).await.status, 400);

    // Paused: no quiet renewal, and the app's tokens are dead.
    p.sql("UPDATE people SET state = 'paused' WHERE id = 'a1'").await;
    assert!(b.see(&wish("photos", "&prompt=none")).await.to.contains("error="));
    let r = Request::builder().uri("/api/oidc/userinfo").header(
        "authorization",
        format!("Bearer {}", got["access_token"].as_str().unwrap()),
    );
    assert_eq!(p.send(r, String::new()).await.status, 401);
}

#[tokio::test]
async fn what_an_account_must_still_prove() {
    let p = with_apps().await;
    let mut b = p.browser(AWAY);
    b.sign_in("admin", "right password", "").await;
    b.sign_in("ana", "right password", "").await;
    let quiet = b.see(&wish("books", "&prompt=none")).await.to;
    assert!(quiet.contains("error="), "{quiet}");
    let page = b.app("books", "").await;
    let g = b.pick(&page, "ana", &[]).await;
    assert!(
        g.status == 200 && g.to.is_empty() && g.body.contains("no key or codes yet") && !g.body.contains("code="),
        "this app wants both"
    );
    // An app on the phone: a page between, never a form that leads there.
    let to = b
        .see(&wish("photos", "").replace(&encode(BACK), &encode(PHONE)))
        .await
        .to;
    let g = b.pick(&to, "ana", &[]).await;
    assert_eq!((g.status.as_u16(), &g.to[..]), (200, ""));
    assert!(g.body.contains(&format!("href=\"{PHONE}?code=")));
    // Admin is not in use and always asks for a key.
    p.sql("UPDATE sessions SET second_at = first_at").await;
    let page = b.app("photos", "").await;
    let g = b.pick(&page, "admin", &[("pin", "123456"), ("code", "123456")]).await;
    assert!(
        g.status == 200 && !g.body.contains("?code=") && g.body.contains("security key"),
        "{}",
        g.body
    );
}

/// The app's web address sends people on to their phone: its form must not lead there either.
#[tokio::test]
async fn an_app_that_hands_people_on() {
    let mut cfg = with_apps().await.app.cfg.clone();
    cfg.openid.as_mut().unwrap().clients[0].hands_on = true;
    let p = porter_with(cfg).await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let page = b.app("photos", "").await;
    let g = b.see(&page).await;
    assert_eq!((g.status.as_u16(), &g.to[..]), (200, ""));
    assert!(g.body.contains(&format!("href=\"{BACK}?code=")));
}

/// The calls of an Android app with its own screens, in its order.
#[tokio::test]
async fn an_app_that_signs_in_by_itself() {
    use serde_json::{Value, json};
    let p = porter().await;
    let mut b = p.browser(AWAY);
    // It takes everything before the question mark for porter's address.
    let found = b.open(PHOTOS).await.to;
    assert_eq!(found.split('?').next().unwrap().trim_end_matches('/'), ORIGIN);
    let (s, state) = b.call("GET", "/api/state", Value::Null).await;
    assert_eq!(
        (s, &state["status"], &state["data"]["authentication_level"]),
        (200, &json!("OK"), &json!(0))
    );
    assert!(b.call("GET", "/api/firstfactor/passkey", Value::Null).await.1["data"]["publicKey"]["rpId"].is_string());

    let with = |name: &str, password: &str, to: &str| json!({"username": name, "password": password, "keepMeLoggedIn": true, "requestMethod": "GET", "targetURL": to});
    let (s, no) = b.call("POST", "/api/firstfactor", with("ana", "wrong", PHOTOS)).await;
    assert_eq!((s, &no["status"]), (401, &json!("KO")));
    assert_eq!(
        b.call("POST", "/api/firstfactor", with("nobody", "wrong", PHOTOS))
            .await,
        (s, no)
    );
    let (s, yes) = b
        .call("POST", "/api/firstfactor", with("ana", "right password", PHOTOS))
        .await;
    assert_eq!((s, &yes["data"]["redirect"]), (200, &json!(PHOTOS)));
    let g = b.open(PHOTOS).await;
    assert_eq!((g.status.as_u16(), &g.who[..]), (200, "ana"));
    let (_, elsewhere) = b
        .call(
            "POST",
            "/api/firstfactor",
            with("ana", "right password", "https://evil.example.com/"),
        )
        .await;
    assert!(elsewhere["data"]["redirect"].is_null());

    // Two factors: no way on until the second.
    let sealed = p.app.seal.close(b"12345678901234567890", "codes:secret:c3").unwrap();
    let put = move |t: &store::Transaction| Ok(t.execute("INSERT INTO codes VALUES ('c3', ?1, 0, 0)", [sealed])?);
    p.app.store.change(put).await.unwrap();
    let mut b = p.browser(AWAY);
    let (s, half) = b
        .call("POST", "/api/firstfactor", with("admin", "right password", ROUTER))
        .await;
    assert_eq!((s, half), (200, json!({"status": "OK"})));
    assert_eq!(b.open(ROUTER).await.status, 401);
    let level = b.call("GET", "/api/state", Value::Null).await.1["data"].clone();
    assert_eq!(
        (&level["authentication_level"], &level["factor_knowledge"]),
        (&json!(1), &json!(true))
    );
    let who = b.call("POST", "/api/user/info", json!({})).await.1["data"].clone();
    assert_eq!(
        (&who["has_totp"], &who["has_webauthn"], &who["method"]),
        (&json!(true), &json!(false), &json!("totp"))
    );
    let code = |c: &str| json!({"token": c, "targetURL": ROUTER});
    assert_eq!(b.call("POST", "/api/secondfactor/totp", code("nonsense")).await.0, 401);
    let right = signin::code::now_for_tests(b"12345678901234567890", crate::app::now());
    let (s, yes) = b.call("POST", "/api/secondfactor/totp", code(&right)).await;
    assert_eq!((s, &yes["data"]["redirect"]), (200, &json!(ROUTER)));
    assert_eq!(b.open(ROUTER).await.status, 200);
    assert_eq!(b.call("POST", "/api/logout", json!({})).await.0, 200);
    assert_eq!(b.open(ROUTER).await.status, 401);
    assert_eq!(
        b.call("POST", "/api/user/info", json!({})).await.0,
        403,
        "nothing about anybody without signing in"
    );
}

#[tokio::test]
async fn no_page_of_another_site_makes_those_calls() {
    use serde_json::json;
    let p = porter().await;
    let body = json!({"username": "ana", "password": "right password", "targetURL": PHOTOS});
    let json = ("content-type", "application/json");
    for headers in [
        vec![("content-type", "text/plain")],
        vec![("content-type", "application/x-www-form-urlencoded")],
        vec![],
        vec![json, ("origin", "https://photos.example.org")],
        vec![json, ("origin", "null")],
        vec![json, ("sec-fetch-site", "same-site")],
        vec![json, ("sec-fetch-site", "cross-site")],
    ] {
        let mut b = p.browser(AWAY);
        assert_eq!(
            b.call_as("POST", "/api/firstfactor", body.clone(), &headers).await.0,
            403,
            "{headers:?}"
        );
        assert!(!b.jar.contains_key(MAIN));
    }
    let mut b = p.browser(AWAY);
    for i in 0..21 {
        let wrong = json!({"username": format!("x{i}"), "password": "guess"});
        b.call("POST", "/api/firstfactor", wrong).await;
    }
    assert_eq!(
        b.call("POST", "/api/firstfactor", body).await.0,
        429,
        "the same limit as the page's"
    );
}

#[tokio::test]
async fn what_a_helper_may_ask() {
    use serde_json::{Value, json};
    let p = porter().await;
    p.sql("UPDATE people SET state = 'paused' WHERE name = 'bob'; UPDATE people SET email_ok = 1")
        .await;
    const KEY: &str = "0123456789abcdef0123456789abcdef";
    let inside = crate::inside::router(p.app.clone(), KEY.into(), vec!["user".into(), "other".into()]);
    let ask = |key: &'static str, what: &'static str, body: Value| {
        let inside = inside.clone();
        async move {
            let r = Request::post(format!("/inside/{what}")).header("x-porter-key", key);
            let r = inside
                .oneshot(r.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            let status = r.status().as_u16();
            let body = to_bytes(r.into_body(), 1 << 20).await.unwrap();
            (status, serde_json::from_slice::<Value>(&body).unwrap_or_default())
        }
    };
    let try_it = |name: &str, password: &str| json!({"name": name, "password": password, "ip": AWAY});
    for key in ["", "0123456789abcdef0123456789abcdee"] {
        assert_eq!(ask(key, "people", json!({})).await.0, 403);
        assert_eq!(ask(key, "password", try_it("ana", "right password")).await.0, 403);
    }
    let (_, all) = ask(KEY, "people", json!({})).await;
    let bob = all.as_array().unwrap().iter().find(|p| p["name"] == "bob").unwrap();
    assert_eq!(bob["active"], false);
    assert!(
        !all.to_string().contains("argon2") && !all.to_string().contains('@'),
        "names and groups only"
    );
    assert_eq!(
        ask(KEY, "password", try_it("Ana", "right password")).await,
        (200, json!(true))
    );
    assert_eq!(ask(KEY, "password", try_it("ana", "wrong")).await, (200, json!(false)));
    assert_eq!(
        ask(KEY, "password", try_it("nobody", "wrong")).await,
        (200, json!(false))
    );

    assert!(
        all.as_array().unwrap().iter().all(|p| p["name"] != "admin"),
        "not theirs"
    );
    assert_eq!(
        ask(KEY, "password", try_it("admin", "right password")).await,
        (200, json!(false))
    );

    let before = p.letters().await.len();
    ask(KEY, "new-device", json!({"app": "Films", "name": "ana", "ip": AWAY})).await;
    assert_eq!(p.letters().await.len(), before + 1);
    // Guessing through a helper stops where it stops on the page.
    for _ in 0..25 {
        ask(KEY, "password", try_it("ana", "guess")).await;
    }
    assert_eq!(ask(KEY, "password", try_it("ana", "right password")).await.1, false);
    assert_eq!(p.browser(AWAY).sign_in("ana", "right password", "").await.status, 429);
    // But not for whom the helper saw there before; and that has an end too.
    let known = |password: &str| json!({"name": "ana", "password": password, "ip": AWAY, "known": true});
    assert_eq!(ask(KEY, "password", known("right password")).await.1, true);
    for _ in 0..30 {
        ask(KEY, "password", known("guess")).await;
    }
    assert_eq!(ask(KEY, "password", known("right password")).await.1, false);
}

/// What the owner chose on the invite holds for an app's own sign-in too. Whoever needs a second factor and has
/// none sets one up on the way.
#[tokio::test]
async fn an_invite_with_only_a_password() {
    let p = with_apps().await;
    let mut o = owner(&p).await;
    let page = "/people/invite";
    // For eva a password is enough for one app and not for the other.
    for (name, easy) in [("leo", false), ("eva", true)] {
        let mut form = vec![
            ("name", name),
            ("gives:films", "1"),
            ("gives:series", "1"),
            ("days", "7"),
        ];
        form.extend(easy.then_some(("one:films", "1")));
        // Something wrong elsewhere: the page comes back with the choice.
        let wrong: Vec<_> = form.iter().copied().chain([("until", "soon")]).collect();
        let again = o.send(page, page, &wrong).await.body;
        assert_eq!(again.contains("name=\"one:films\" value=\"1\" checked"), easy);
        assert!(again.contains("name=\"one:series\" value=\"1\">"));
        let link = link_in(&o.send(page, page, &form).await.body, "join");
        let said = o.see("/people").await.body;
        assert_eq!(said.contains("Only a password for: films."), easy);
        let (code, pw) = (link.split('=').nth(1).unwrap().to_string(), "a long password");
        let form = [("code", &code[..]), ("name", name), ("password", pw), ("again", pw)];
        let mut b = p.browser(AWAY);
        b.send(&link, "/join", &form).await;
        b.sign_in(name, pw, "").await;
        let ask = b.app("music", "").await;
        let got = b.see(&ask).await;
        if easy {
            let (status, got) = p.redeem("music", &got.to).await;
            assert_eq!((status.as_u16(), &p.whose(&got).await[..]), (200, "eva"));
            let ask = b.app("tales", "").await;
            let got = b.see(&ask).await;
            assert!(got.to.is_empty() && got.body.contains("Set up codes now"), "{}", got.to);
            continue;
        }
        assert!(got.to.is_empty() && got.body.contains("Set up codes now"), "{}", got.to);
        let codes = format!("/codes?rd={}", encode(&format!("{ORIGIN}{ask}")));
        assert!(got.body.contains(&codes));
        let sealed = value(&b.see(&codes).await.body, "prompt");
        let typed = p.new_code(&sealed, "leo").await;
        let rd = format!("{ORIGIN}{ask}");
        let form = [("prompt", &sealed[..]), ("code", &typed), ("rd", &rd)];
        assert_eq!(b.send(&codes, "/codes", &form).await.to, rd, "back to the app");
        let to = b.see(&ask).await.to;
        assert_eq!(p.redeem("music", &to).await.0, 200);
    }
}

/// Some apps ask for both factors whatever the owner ticked, by every way in; the rest of the group stays as it is.
#[tokio::test]
async fn a_password_is_never_enough_for_some_apps() {
    let mut cfg = apps_config();
    let all = &mut cfg.openid.as_mut().unwrap().clients;
    let mut radio = all.iter().find(|c| c.id == "music").unwrap().clone();
    radio.id = "radio".into();
    all.push(radio);
    cfg.always_both = serde_json::from_value(serde_json::json!([
        {"app": "Safe", "clients": ["music"], "sites": ["photos.example.org", "open.example.org"]},
        {"app": "Tales", "clients": ["tales"]},
    ]))
    .unwrap();
    cfg.check().unwrap();
    let p = porter_with(cfg).await;
    p.sql("INSERT INTO groups (person, name, one_ok) VALUES ('b2', 'films', 1), ('b2', 'series', 1)")
        .await;

    // What the owner sees: a choice for films, with what it does not count for; none at all for series.
    let mut o = owner(&p).await;
    for page in ["/people/invite", "/people/one?id=b2"] {
        let seen = o.see(page).await.body;
        assert!(seen.contains("name=\"one:films\"") && seen.contains("Both factors all the same for: Safe<"));
        assert!(
            !seen.contains("one:series") && seen.contains("Always both factors<"),
            "{page}"
        );
    }
    assert!(o.see("/people").await.body.contains("Only a password for: films."));

    let mut b = p.browser(AWAY);
    b.sign_in("bob", "right password", "").await;
    let ask = b.app("radio", "").await;
    let to = b.see(&ask).await.to;
    assert_eq!(p.redeem("radio", &to).await.0, 200, "as before");
    let ask = b.app("tales", "").await;
    assert!(b.see(&ask).await.body.contains("Set up codes now"));
    let ask = b.app("music", "").await;
    let got = b.see(&ask).await;
    let rd = format!("{ORIGIN}{ask}");
    let codes = format!("/codes?rd={}", encode(&rd));
    assert!(got.to.is_empty() && got.body.contains(&codes), "{}", got.to);
    // Setting one up takes being at home or a code by mail, as always; then on to the app.
    b.ip = HOME.into();
    let sealed = value(&b.see(&codes).await.body, "prompt");
    let typed = p.new_code(&sealed, "bob").await;
    let form = [("prompt", &sealed[..]), ("code", &typed), ("rd", &rd)];
    assert_eq!(b.send(&codes, "/codes", &form).await.to, rd, "back to the app");
    let to = b.see(&ask).await.to;
    assert_eq!(p.redeem("music", &to).await.0, 200);

    // Its site, though the rule says one factor.
    let mut ana = p.browser(AWAY);
    ana.sign_in("ana", "right password", "").await;
    assert_ne!(ana.open(PHOTOS).await.status, 200);
    assert_eq!(
        ana.open("https://open.example.org/").await.status,
        200,
        "open to anybody"
    );
    p.sql("UPDATE sessions SET second_at = first_at WHERE person = 'a1'")
        .await;
    assert_eq!(ana.open(PHOTOS).await.status, 200);
}
