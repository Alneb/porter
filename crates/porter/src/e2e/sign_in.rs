// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signing in and out, and what is asked before a way in changes.

use serde_json::json;

use super::*;

#[tokio::test]
async fn in_with_a_password() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    let g = b.open(PHOTOS).await;
    assert_eq!(g.status, 401);
    let page = g.to.strip_prefix(ORIGIN).unwrap().to_string();
    assert!(page.starts_with("/?rd="), "as Authelia's");
    let page = b.see(&page).await.to;
    let g = b.see(&page).await;
    assert!(g.body.contains("<strong>photos.example.org</strong>"));
    assert_eq!(value(&g.body, "rd"), PHOTOS);
    let g = b.sign_in("ana", "right password", PHOTOS).await;
    assert_eq!((g.status.as_u16(), &g.to[..]), (303, PHOTOS));
    let g = b.open(PHOTOS).await;
    assert_eq!((g.status.as_u16(), &g.who[..]), (200, "ana"));
    assert_eq!(b.open(ROUTER).await.status, 403);
    assert_eq!(b.open("https://open.example.org/").await.status, 200);

    let g = b.send("/accounts", "/signout", &[]).await;
    assert_eq!(g.to, "/signin");
    assert_eq!(b.open(PHOTOS).await.status, 401);
}

#[tokio::test]
async fn cookies_are_kept_to_their_place() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    let g = b.sign_in("ana", "right password", "").await;
    assert_eq!(g.to, "/me");
    for c in &g.set {
        assert!(c.contains("; Secure; HttpOnly; SameSite=Lax"), "{c}");
        assert_eq!(c.contains("Domain="), c.starts_with(SITE), "{c}");
    }
    // An app that got the site cookie: it is worth nothing on porter's own pages.
    let mut app = p.browser(AWAY);
    app.jar.insert(MAIN.into(), b.jar[SITE].clone());
    assert_eq!(app.see("/me").await.to, "/signin");
    app.jar.insert(SITE.into(), b.jar[MAIN].clone());
    assert_eq!(app.open(PHOTOS).await.status, 401);
}

#[tokio::test]
async fn wrong_is_always_the_same() {
    let p = porter().await;
    p.sql("UPDATE people SET state = 'paused' WHERE name = 'bob'").await;
    let mut seen = Vec::new();
    for (name, password) in [
        ("ana", "wrong"),
        ("nobody", "wrong"),
        ("bob", "right password"),
        ("ana@example.net", "right password"),
    ] {
        let mut b = p.browser(AWAY);
        let g = b.sign_in(name, password, "").await;
        assert!(!b.jar.contains_key(MAIN));
        let body = g.body.replace(&value(&g.body, "token"), "").replace(name, "");
        seen.push((g.status, body));
    }
    assert_eq!(seen[0].0, 403);
    assert!(seen.iter().all(|s| *s == seen[0]), "a difference tells who exists");
    p.sql("UPDATE people SET email_ok = 1 WHERE name = 'ana'").await;
    let mut b = p.browser(AWAY);
    assert_eq!(
        b.sign_in("ana@example.net", "right password", "").await.to,
        "/me",
        "confirmed: works as a name"
    );
}

#[tokio::test]
async fn only_forms_of_ours() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    let token = value(&b.see("/signin").await.body, "token");
    let form = [("name", "ana"), ("password", "right password"), ("token", &token[..])];
    for origin in ["", "null", "https://photos.example.org"] {
        assert_eq!(b.go("POST", "/signin", origin, &form).await.status, 403);
    }
    let mut other = p.browser(AWAY);
    other.see("/signin").await;
    assert_eq!(
        other.go("POST", "/signin", ORIGIN, &form).await.status,
        403,
        "another browser's token"
    );
    assert_eq!(b.go("POST", "/signin", ORIGIN, &form).await.status, 303);
    let g = b.go("POST", "/signout", ORIGIN, &form).await;
    assert!(
        g.status == 403 && g.body.contains("You are still signed in"),
        "said, not hidden"
    );
    assert_eq!(
        b.see("/me").await.status,
        200,
        "the token from before signing in signs nobody out"
    );
}

#[tokio::test]
async fn a_stranger_does_not_lock_the_owner_out() {
    let p = porter().await;
    let mut owner = p.browser(AWAY);
    owner.sign_in("ana", "right password", "").await;
    owner.send("/accounts", "/signout", &[]).await;
    assert!(owner.jar.contains_key(KNOWN));
    for i in 0..31 {
        let mut b = p.browser(&format!("198.51.{i}.1"));
        b.sign_in("ana", "guess", "").await;
    }
    let mut stranger = p.browser("198.51.99.1");
    assert_eq!(stranger.sign_in("ana", "right password", "").await.status, 429);
    assert_eq!(owner.sign_in("ana", "right password", "").await.status, 303);
}

#[tokio::test]
async fn a_second_step_and_its_code() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    let second = format!("/second?rd={}", encode(ROUTER));
    assert_eq!(b.sign_in("admin", "right password", ROUTER).await.to, second);
    let g = b.open(ROUTER).await;
    let home = format!("/?rd={}", encode(ROUTER));
    assert_eq!((g.status.as_u16(), g.to), (401, format!("{ORIGIN}{home}")));
    assert_eq!(b.see(&home).await.to, second);
    assert!(b.see(&second).await.body.contains("not set up a key or codes"));

    let sealed = p.app.seal.close(b"12345678901234567890", "codes:secret:c3").unwrap();
    p.app
        .store
        .change(move |t| Ok(t.execute("INSERT INTO codes VALUES ('c3', ?1, 0, 0)", [sealed])?))
        .await
        .unwrap();
    let before = b.jar[MAIN].clone();
    for _ in 0..10 {
        let g = b
            .send(&second, "/second/code", &[("code", "nonsense"), ("rd", ROUTER)])
            .await;
        assert!(g.status == 403 && g.body.contains("That code is not right"));
    }
    let g = b
        .send(&second, "/second/code", &[("code", "nonsense"), ("rd", ROUTER)])
        .await;
    assert!(g.body.contains("Too many tries"));
    assert_eq!(b.jar[MAIN], before);
    assert_eq!(b.open(ROUTER).await.status, 401);
}

#[tokio::test]
async fn pausing_works_at_once() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    assert_eq!(b.open(PHOTOS).await.status, 200);
    let by = people::By { id: "c3", place: "" };
    p.app
        .store
        .change(move |t| people::pause(t, by, "a1", 1))
        .await
        .unwrap();
    assert_eq!(b.open(PHOTOS).await.status, 401);
    p.app
        .store
        .change(move |t| people::resume(t, by, "a1", 1))
        .await
        .unwrap();
    assert_eq!(b.open(PHOTOS).await.status, 401, "an old session does not come back");
}

#[tokio::test]
async fn unclear_questions_are_refused() {
    let p = porter().await;
    let ask = |h: Vec<(&'static str, &'static str)>| {
        let r = h
            .iter()
            .fold(Request::builder().uri("/api/authz/auth-request"), |r, (k, v)| {
                r.header(*k, *v)
            });
        p.send(r, String::new())
    };
    let (ip, m) = (("x-real-ip", AWAY), ("x-original-method", "GET"));
    let open = ("x-original-url", "https://open.example.org/");
    assert_eq!(ask(vec![ip, m, open]).await.status, 200);
    assert_eq!(ask(vec![m, open]).await.status, 403);
    assert_eq!(ask(vec![ip, open]).await.status, 403);
    assert_eq!(ask(vec![ip, m]).await.status, 403);
    assert_eq!(ask(vec![ip, m, open, ("x-original-url", PHOTOS)]).await.status, 403);
    assert_eq!(
        ask(vec![ip, m, ("x-original-url", "http://open.example.org/")])
            .await
            .status,
        403
    );
    assert_eq!(
        ask(vec![ip, m, ("x-original-url", "https://open.example.org/%zz")])
            .await
            .status,
        403
    );
}

#[tokio::test]
async fn languages_and_nowhere_else() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    let g = b.see("/look?lang=es&back=/signin").await;
    assert_eq!(g.to, "/signin");
    assert!(b.see("/signin").await.body.contains("Usar una llave de acceso"));
    for back in ["//evil.net", "https://evil.net", "/%5Cevil.net"] {
        assert_eq!(b.see(&format!("/look?lang=en&back={back}")).await.to, "/");
    }
    let g = b.sign_in("ana", "right password", "https://evil.net/").await;
    assert_eq!(g.to, "/me");
}

#[tokio::test]
async fn a_new_password_needs_a_proof_and_ends_the_rest() {
    let p = porter().await;
    let (mut b, mut other) = (p.browser(AWAY), p.browser(AWAY));
    b.sign_in("ana", "right password", "").await;
    other.sign_in("ana", "right password", "").await;
    assert!(b.see("/devices").await.body.contains("End all others"));
    let new = [("password", "a brand new one"), ("again", "a brand new one")];

    p.sql("UPDATE sessions SET first_at = first_at - 1000").await;
    assert_eq!(b.see("/password").await.to, "/again?rd=/password");
    assert_eq!(b.send("/me", "/password/new", &new).await.to, "/again?rd=/password/new");
    let wrong = b.send("/again", "/again", &[("password", "wrong")]).await;
    assert_eq!(wrong.status, 403);
    let g = b
        .send(
            "/again?rd=/password/new",
            "/again",
            &[("password", "right password"), ("rd", "https://evil.net/")],
        )
        .await;
    assert_eq!(g.to, "/password");
    let short = b
        .send(
            "/password/new",
            "/password/new",
            &[("password", "short"), ("again", "short")],
        )
        .await;
    assert_eq!(short.status, 403);
    assert_eq!(b.send("/password/new", "/password/new", &new).await.status, 200);

    assert_eq!(b.open(PHOTOS).await.status, 200, "the one that asked stays");
    assert_eq!(other.open(PHOTOS).await.status, 401);
    assert_eq!(other.sign_in("ana", "right password", "").await.status, 403);
    assert_eq!(other.sign_in("ana", "a brand new one", "").await.status, 303);
}

#[tokio::test]
async fn a_password_alone_does_not_touch_the_ways_in_of_who_has_codes() {
    let p = porter().await;
    let mut thief = p.browser(AWAY);
    thief.sign_in("ana", "right password", "").await;
    let sealed = p.app.seal.close(b"12345678901234567890", "codes:secret:a1").unwrap();
    p.app
        .store
        .change(move |t| Ok(t.execute("INSERT INTO codes VALUES ('a1', ?1, 0, 0)", [sealed])?))
        .await
        .unwrap();
    assert_eq!(thief.see("/password").await.to, "/again?rd=/password");
    let g = thief.send("/again", "/again", &[("password", "right password")]).await;
    assert_eq!(g.status, 403);
    let new = [("password", "a brand new one"), ("again", "a brand new one")];
    assert_eq!(
        thief.send("/me", "/password/new", &new).await.to,
        "/again?rd=/password/new"
    );
    assert_eq!(
        thief.send("/me", "/switching", &[("ask", "nothing")]).await.to,
        "/again?rd=/password"
    );
    assert_eq!(
        thief.sign_in("ana", "right password", "").await.status,
        303,
        "the password was not changed"
    );
}

#[tokio::test]
async fn a_forgotten_password_tells_nothing() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1 WHERE name = 'ana'").await;
    let mut seen = Vec::new();
    for name in ["ana", "bob", "nobody"] {
        let g = p.browser(AWAY).send("/forgot", "/forgot", &[("name", name)]).await;
        seen.push((g.status, g.body));
    }
    assert!(seen.iter().all(|s| *s == seen[0]));
    let sent = p.app.store.change({
        let app = p.app.clone();
        move |t| crate::mail::all(t, &app.seal)
    });
    let sent = sent.await.unwrap();
    assert_eq!(sent.len(), 1, "one for ana, whose email is confirmed");
    assert!(sent[0].to == "ana@example.net" && sent[0].text.contains("/reset?code="));
    p.browser(HOME).send("/forgot", "/forgot", &[("name", "ana")]).await;
    assert_eq!(p.letters().await.len(), 1, "not again at once");
}

/// Anybody can ask for a link in somebody else's name: that must not end the one they are about to use.
#[tokio::test]
async fn a_stranger_who_asks_ends_no_link() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1").await;
    let printed = crate::links::print(&p.app, "ana", Purpose::NewPassword).await.unwrap();
    let of = |url: &str| format!("/reset?code={}", url.split('=').nth(1).unwrap().trim());
    let mut all = vec![of(&printed)];
    for n in 1..8 {
        // Six minutes later each time.
        p.sql("UPDATE links SET until = until - 360 WHERE data = 'asked'").await;
        p.browser(AWAY).send("/forgot", "/forgot", &[("name", "ana")]).await;
        let sent = p.letters().await;
        assert_eq!(sent.len(), n.min(5), "five a day");
        all.push(of(&link_in(&sent.last().unwrap().text, "reset")));
    }
    all.dedup();
    assert_eq!(all.len(), 6);
    let mut b = p.browser(AWAY);
    for l in &all {
        assert_eq!(b.see(l).await.status, 200, "{l}");
    }
    // One is used: the rest are over.
    let code = all[2].split('=').nth(1).unwrap().to_string();
    let form = [
        ("code", &code[..]),
        ("password", "a new password"),
        ("again", "a new password"),
    ];
    assert_eq!(b.send(&all[2], "/reset", &form).await.to, "/signin");
    for l in &all {
        assert_eq!(b.see(l).await.status, 404, "{l}");
    }
}

#[tokio::test]
async fn a_lost_phone() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1; INSERT INTO switching (person, ask, not_home) VALUES ('a1', 'key', 1)")
        .await;
    assert_eq!(
        p.browser(AWAY).see("/lost").await.to,
        "/signin",
        "only after the password"
    );
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    assert!(p.letters().await[0].subject.contains("browser not seen before"));
    b.send("/lost", "/lost", &[]).await;
    let sent = p.letters().await;
    let link = link_in(&sent[1].text, "recover");
    let code = link.split('=').nth(1).unwrap().to_string();
    assert_eq!(b.see(&link).await.status, 200);
    assert_eq!(b.see("/me").await.status, 200, "looking changes nothing");
    assert_eq!(b.send(&link, "/recover", &[("code", &code)]).await.status, 200);
    assert_eq!(b.see("/me").await.to, "/signin");
    assert_eq!(b.see(&link).await.status, 404, "used up");
    let left = p
        .app
        .store
        .change(|t| Ok(t.query_row("SELECT count(*) FROM switching", [], |r| r.get::<_, i64>(0))?));
    assert_eq!(left.await.unwrap(), 0);
    assert_eq!(
        b.sign_in("ana", "right password", "").await.to,
        "/me",
        "the password stays"
    );
    assert_eq!(p.letters().await.len(), 3, "and she is told");

    let mut o = owner(&p).await;
    let before = p.letters().await.len();
    o.send("/lost", "/lost", &[]).await;
    o.send("/people/invite", "/people/lost-key", &[("id", "c3")]).await;
    assert_eq!(
        p.letters().await.len(),
        before,
        "the owner's account: only on the server"
    );
    p.sql("UPDATE people SET email_ok = 0 WHERE id = 'a1'").await;
    let shown = o.send("/people/one?id=a1", "/people/lost-key", &[("id", "a1")]).await;
    link_in(&shown.body, "recover");
    let printed = crate::links::print(&p.app, "admin", Purpose::Recover).await.unwrap();
    assert_eq!(b.see(printed.strip_prefix(ORIGIN).unwrap()).await.status, 200);
}

#[tokio::test]
async fn a_site_that_does_not_see_the_cookie_does_not_go_round() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", PHOTOS).await;
    b.jar.remove(SITE);
    let home = b.open(PHOTOS).await.to;
    let next = b.see(home.strip_prefix(ORIGIN).unwrap()).await.to;
    assert_eq!(next, format!("/signin?rd={}", encode(PHOTOS)));
}

#[tokio::test]
async fn an_address_nobody_answered_from_is_told_to_no_site() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let site = b.jar[SITE].clone();
    let ask = || {
        let r = Request::builder()
            .uri("/api/authz/auth-request")
            .header("x-real-ip", AWAY);
        let r = r.header("cookie", format!("{SITE}={site}"));
        let r = r
            .header("x-original-url", "https://photos.example.org/")
            .header("x-original-method", "GET");
        p.router.clone().oneshot({
            let mut r = r.body(Body::empty()).unwrap();
            r.extensions_mut()
                .insert(ConnectInfo("127.0.0.1:9".parse::<SocketAddr>().unwrap()));
            r
        })
    };
    let r = ask().await.unwrap();
    assert_eq!(
        (r.status(), r.headers()["remote-email"].to_str().unwrap()),
        (StatusCode::OK, "")
    );
    p.sql("UPDATE people SET email_ok = 1").await;
    assert_eq!(ask().await.unwrap().headers()["remote-email"], "ana@example.net");
}

#[tokio::test]
async fn the_first_second_factor_needs_more_than_a_password() {
    let p = porter().await;
    let mut thief = p.browser(AWAY);
    thief.sign_in("ana", "right password", "").await;
    assert_eq!(thief.see("/codes").await.status, 403);
    assert_eq!(thief.send("/me", "/keys/add/ask", &[]).await.status, 403);
    let mut home = p.browser(HOME);
    home.sign_in("ana", "right password", "").await;
    assert_eq!(home.see("/codes").await.status, 200);
    p.sql("UPDATE people SET linked_at = unixepoch()").await;
    assert_eq!(thief.see("/codes").await.status, 200, "chose the password with a link");
}

#[tokio::test]
async fn a_mailbox_is_not_worth_both_factors() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1, linked_at = unixepoch() - 86400 WHERE id = 'a1'")
        .await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let before = p.letters().await.len();
    b.send("/lost", "/lost", &[]).await;
    assert_eq!(p.letters().await.len(), before);
}

#[tokio::test]
async fn a_new_password_ends_what_the_old_one_began() {
    let p = porter().await;
    // An address may be changed for a day after a link.
    p.sql("UPDATE people SET linked_at = unixepoch() WHERE id = 'a1'").await;
    let mut thief = p.browser(AWAY);
    thief.sign_in("ana", "right password", "").await;
    thief.send("/email", "/email", &[("email", "thief@example.org")]).await;
    let sent = p.letters().await;
    let link = link_in(&sent.last().unwrap().text, "confirm");
    p.sql(
        "INSERT INTO tokens VALUES ('t', x'00', 'a1', 'x', 'photos.example.org', '', 0, 0, 0, 0, 0, 9000000000, NULL)",
    )
    .await;
    let mut ana = p.browser(HOME);
    ana.sign_in("ana", "right password", "").await;
    let new = "another long password";
    assert_eq!(
        ana.send("/password/new", "/password/new", &[("password", new), ("again", new)])
            .await
            .status,
        200
    );
    assert_eq!(thief.see(&link).await.status, 404);
    let left: i64 = p
        .app
        .store
        .change(|t| Ok(t.query_row("SELECT count(*) FROM tokens", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn an_ended_account_looks_like_a_wrong_password() {
    let p = porter().await;
    p.sql("UPDATE people SET until = 1 WHERE id = 'a1'").await;
    let right = p.browser(AWAY).sign_in("ana", "right password", "").await;
    let wrong = p.browser(AWAY).sign_in("ana", "wrong password", "").await;
    // Each page has a token of its own.
    let plain = |g: &Got| g.body.replace(&value(&g.body, "token"), "");
    assert_eq!((right.status, plain(&right)), (wrong.status, plain(&wrong)));
}

#[test]
fn one_name_for_a_site() {
    assert!(crate::door::split("https://router.example.org./").is_none());
}

/// The pass nginx hands to the helper, if there is one.
async fn pass(p: &Porter, cookie: String, url: &str) -> Option<String> {
    told(p, cookie, url, "x-porter-pass").await
}

/// What nginx is told about whoever has this cookie, in one header.
pub async fn told(p: &Porter, cookie: String, url: &str, header: &str) -> Option<String> {
    let r = Request::builder()
        .uri("/api/authz/auth-request")
        .header("x-real-ip", AWAY)
        .header("cookie", cookie)
        .header("x-original-url", url)
        .header("x-original-method", "GET");
    let mut r = r.body(Body::empty()).unwrap();
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    r.extensions_mut().insert(ConnectInfo(peer));
    let r = p.router.clone().oneshot(r).await.unwrap();
    let given = r.headers().get(header);
    given.map(|v| v.to_str().unwrap().to_string())
}

#[tokio::test]
async fn a_pass_for_the_helper_and_only_with_a_session() {
    const KEY: &str = "0123456789abcdef0123456789abcdef";
    let mut p = porter().await;
    p.router = Router::new();
    Arc::get_mut(&mut p.app).expect("the router is gone").pass_key = Some(KEY.into());
    p.router = router(p.app.clone());
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let site = b.jar[SITE].clone();
    let given = pass(&p, format!("{SITE}={site}"), PHOTOS).await.unwrap();
    let who = ::inside::open_pass(KEY, "photos.example.org", &given, crate::app::now()).unwrap();
    assert_eq!((&who.user[..], who.factors), ("ana", 1));
    assert_eq!(pass(&p, format!("{SITE}={site}"), ROUTER).await, None, "refused there");
    assert_eq!(
        pass(&p, String::new(), "https://open.example.org/").await,
        None,
        "nobody"
    );
}

/// Any page can load this in its visitors' browsers: they must not get their address banned for it.
#[tokio::test]
async fn another_page_cannot_get_a_visitor_banned() {
    let p = porter().await;
    log();
    for (site, line) in [(Some("cross-site"), false), (Some("none"), true), (None, true)] {
        for page in ["join", "reset", "confirm"] {
            let r = Request::get(format!("/{page}?code=guess")).header("x-real-ip", AWAY);
            let r = site.iter().fold(r, |r, s| r.header("sec-fetch-site", *s));
            assert_eq!(p.send(r, String::new()).await.status, 404);
            let said = log();
            assert_eq!(
                said.contains("sign-in refused: a link that does not work"),
                line,
                "{site:?} {said}"
            );
        }
    }
}

/// Somebody took a name with an invite, and later the configuration means another person by it.
#[tokio::test]
async fn what_is_written_for_a_name_is_not_for_who_took_it() {
    let mut cfg = example();
    let ana = json!([{"name": "ana", "groups": ["admin"]}]);
    cfg.people = serde_json::from_value(ana).unwrap();
    let rules = json!({"default_policy": "deny", "rules": [
        {"domain": "photos.example.org", "policy": "one_factor", "subject": "group:user"},
        {"domain": "router.example.org", "policy": "one_factor", "subject": "user:ana"},
    ]});
    cfg.rules = serde_json::from_value(rules).unwrap();
    let mut p = porter_with(cfg).await;
    p.router = Router::new();
    Arc::get_mut(&mut p.app).expect("the router is gone").pass_key = Some("0123456789abcdef0123456789abcdef".into());
    p.router = router(p.app.clone());
    p.sql("UPDATE people SET invite = 'i' WHERE name = 'ana'").await;
    p.app.follow().await.expect("it starts");
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let site = format!("{SITE}={}", b.jar[SITE]);
    assert_eq!(b.open(PHOTOS).await.status, 200, "what they had");
    assert_eq!(b.open(ROUTER).await.status, 403);
    assert_eq!(
        pass(&p, site.clone(), PHOTOS).await,
        None,
        "the helper has names of its own"
    );
    crate::links::print(&p.app, "bob", Purpose::Recover)
        .await
        .expect("recover works");
    // The one it means.
    p.sql("UPDATE people SET listed = 1 WHERE name = 'ana'").await;
    assert_eq!(b.open(ROUTER).await.status, 200);
    assert!(pass(&p, site, PHOTOS).await.is_some());
}
