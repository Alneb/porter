// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accounts of one browser, the owner's pages, and people from an invite or the configuration.

use super::*;

#[tokio::test]
async fn several_accounts_and_what_switching_asks() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    b.sign_in("admin", "right password", "").await;
    b.sign_in("bob", "right password", "").await;
    b.sign_in("ana", "right password", "").await;
    let page = b.see("/accounts").await.body;
    assert!(page.contains("<strong>bob</strong>") && page.contains("Asks for its key"));
    let id = |name: &str| {
        let after = &page[page.find(&format!("<strong>{name}</strong>")).unwrap()..];
        value(after, "id")
    };
    let (bob, admin) = (id("bob"), id("admin"));

    // Admin: a key every time, at home too, and a plain form does not get around it.
    b.ip = HOME.into();
    assert_eq!(
        b.send("/accounts", "/accounts/switch", &[("id", &admin)]).await.status,
        403
    );
    assert_eq!(b.open(PHOTOS).await.who, "ana");

    let pin = p
        .app
        .passwords
        .hash(Zeroizing::new("246810".into()))
        .await
        .unwrap()
        .unwrap();
    p.app
        .store
        .change(move |t| Ok(t.execute("INSERT INTO switching VALUES ('b2', 'pin', ?1, 1)", [pin])?))
        .await
        .unwrap();
    b.ip = AWAY.into();
    assert_eq!(
        b.send("/accounts", "/accounts/switch", &[("id", &bob)]).await.status,
        403
    );
    assert_eq!(
        b.send("/accounts", "/accounts/switch", &[("id", &bob), ("pin", "246811")])
            .await
            .status,
        403
    );
    assert_eq!(
        b.send("/accounts", "/accounts/switch", &[("id", &bob), ("pin", "246810")])
            .await
            .to,
        "/me"
    );
    assert_eq!(b.open("https://open.example.org/").await.who, "bob");
    assert_eq!(b.open(PHOTOS).await.status, 403);

    // Not at home: there it asks for nothing.
    let ana = value(
        b.see("/accounts")
            .await
            .body
            .split("<strong>ana</strong>")
            .nth(1)
            .unwrap(),
        "id",
    );
    b.send("/accounts", "/accounts/switch", &[("id", &ana)]).await;
    b.ip = HOME.into();
    assert_eq!(b.send("/accounts", "/accounts/switch", &[("id", &bob)]).await.to, "/me");

    // Another browser cannot use or end them.
    let mut other = p.browser(HOME);
    other.sign_in("ana", "right password", "").await;
    assert_eq!(
        other.send("/accounts", "/accounts/switch", &[("id", &bob)]).await.to,
        "/accounts"
    );
    other.send("/accounts", "/accounts/forget", &[("id", &bob)]).await;
    assert_eq!(b.open("https://open.example.org/").await.who, "bob");
}

#[tokio::test]
async fn people_is_for_the_owner_only() {
    let p = porter().await;
    let mut ana = p.browser(HOME);
    ana.sign_in("ana", "right password", "").await;
    let mut half = p.browser(HOME);
    half.sign_in("admin", "right password", "").await;
    let mut away = owner(&p).await;
    away.ip = AWAY.into();
    for path in [
        "/people",
        "/people/log",
        "/people/invite",
        "/people/one?id=a1",
        "/people/remove?id=a1",
    ] {
        assert_eq!(ana.see(path).await.status, 403, "{path}");
        assert_eq!(away.see(path).await.status, 403, "{path}");
        assert_eq!(p.browser(HOME).see(path).await.to, "/signin", "{path}");
    }
    for path in [
        "/people/pause",
        "/people/remove",
        "/people/new-password",
        "/people/invite",
        "/people/opens",
        "/people/sign-out",
    ] {
        assert_eq!(ana.send("/me", path, &[("id", "b2")]).await.status, 403, "{path}");
    }
    p.sql("UPDATE sessions SET second_at = NULL").await;
    assert_eq!(
        half.see("/people").await.to,
        "/second?rd=https%3A//auth.example.org/people"
    );
}

#[tokio::test]
async fn from_invite_to_removal() {
    let p = porter().await;
    let mut o = owner(&p).await;
    let none = o
        .send(
            "/people/invite",
            "/people/invite",
            &[("name", "x"), ("gives:admin", "1")],
        )
        .await;
    assert!(
        none.status != 200 && !none.body.contains("/join?code="),
        "a group that may not be given"
    );
    let made = o
        .send(
            "/people/invite",
            "/people/invite",
            &[("name", "Film night"), ("gives:films", "1"), ("days", "7")],
        )
        .await;
    let join = link_in(&made.body, "join");

    let mut eva = p.browser(AWAY);
    let page = eva.see(&join).await;
    assert!(page.body.contains("Jellyfin: films") && page.body.contains("So admin can contact you more easily."));
    let code = join.split('=').nth(1).unwrap().to_string();
    let form = |name: &'static str, pw: &'static str| {
        vec![
            ("code", code.clone()),
            ("name", name.into()),
            ("password", pw.into()),
            ("again", pw.into()),
        ]
    };
    for (name, pw, why) in [
        ("ana", "long enough pw", "That name is taken"),
        ("Eva!", "long enough pw", "Small letters"),
        ("eva", "short", "10 to 256"),
    ] {
        let f = form(name, pw);
        let f: Vec<_> = f.iter().map(|(k, v)| (*k, &v[..])).collect();
        assert!(eva.send(&join, "/join", &f).await.body.contains(why), "{why}");
    }
    let f = form("eva", "long enough pw");
    let f: Vec<_> = f.iter().map(|(k, v)| (*k, &v[..])).collect();
    assert_eq!(eva.send(&join, "/join", &f).await.to, "/signin");
    assert_eq!(eva.see(&join).await.status, 404, "used up");
    assert_eq!(eva.sign_in("eva", "long enough pw", "").await.to, "/me");

    let list = o.see("/people").await.body;
    let id = list
        .split("<strong>eva</strong>")
        .nth(1)
        .unwrap()
        .split("/people/one?id=")
        .nth(1)
        .unwrap()[..32]
        .to_string();
    let one = format!("/people/one?id={id}");
    assert!(o.see(&one).await.body.contains("No email"));
    o.send(&one, "/people/pause", &[("id", &id)]).await;
    assert_eq!(eva.see("/me").await.to, "/signin");
    o.send(&one, "/people/resume", &[("id", &id)]).await;
    assert_eq!(eva.see("/me").await.to, "/signin", "the old session stays dead");

    let made = o.send(&one, "/people/new-password", &[("id", &id)]).await;
    let reset = link_in(&made.body, "reset");
    let code = reset.split('=').nth(1).unwrap().to_string();
    let new = [
        ("code", &code[..]),
        ("password", "another long one"),
        ("again", "another long one"),
    ];
    assert_eq!(eva.send(&reset, "/reset", &new).await.to, "/signin");
    assert_eq!(eva.see(&reset).await.status, 404);
    assert_eq!(eva.sign_in("eva", "another long one", "").await.to, "/me");

    // Members and oneself are not removed here.
    o.send("/people/invite", "/people/remove", &[("id", "a1")]).await;
    o.send("/people/invite", "/people/pause", &[("id", "c3")]).await;
    o.send("/people/invite", "/people/remove", &[("id", &id)]).await;
    assert_eq!(eva.sign_in("eva", "another long one", "").await.status, 403);
    assert_eq!(p.browser(AWAY).sign_in("ana", "right password", "").await.to, "/me");
    assert_eq!(o.see("/people").await.status, 200);
    let log = o.see("/people/log").await.body;
    assert!(
        log.contains("made an account") && !log.contains(&code),
        "no link in the log"
    );
}

#[tokio::test]
async fn names_email_and_codes() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1, linked_at = unixepoch()").await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let bad = [("name", "Ana"), ("website", "javascript:alert(1)")];
    assert_eq!(b.send("/about", "/about", &bad).await.status, 403);
    assert!(!b.see("/about").await.body.contains("value=\"Ana\""), "all or nothing");
    let good = [("name", "Ana Ñandú"), ("birthdate", "1990-02-28")];
    assert_eq!(b.send("/about", "/about", &good).await.status, 200);
    assert!(b.see("/about").await.body.contains("Ana Ñandú"));
    let g = b.open(PHOTOS).await;
    assert_eq!(
        (g.status.as_u16(), &g.who[..]),
        (200, "ana"),
        "a name with ñ does not break the door"
    );

    let before = p.letters().await.len();
    assert_eq!(b.send("/email", "/email", &[("email", "not one")]).await.status, 403);
    assert_eq!(
        b.send("/email", "/email", &[("email", "new@example.org")]).await.status,
        200
    );
    let sent = p.letters().await;
    assert_eq!(sent.len(), before + 2);
    assert_eq!(
        (&sent[before].to[..], &sent[before + 1].to[..]),
        ("ana@example.net", "new@example.org"),
        "the old one is told"
    );
    assert!(
        b.see("/about").await.body.contains("ana@example.net"),
        "and stays until the new one answers"
    );
    let link = link_in(&sent[before + 1].text, "confirm");
    let code = link.split('=').nth(1).unwrap().to_string();
    assert_eq!(b.send(&link, "/confirm", &[("code", &code)]).await.status, 200);
    assert!(b.see("/about").await.body.contains("new@example.org"));

    // Codes: the secret is on the page, and turned on by a code from it.
    let page = b.see("/codes").await.body;
    assert!(page.contains("<svg class=\"qr\""));
    let sealed = value(&page, "prompt");
    assert_eq!(
        b.send("/codes", "/codes", &[("prompt", &sealed), ("code", "000000")])
            .await
            .status,
        403
    );
    assert_eq!(
        b.send("/codes", "/codes", &[("prompt", "AAAA"), ("code", "000000")])
            .await
            .to,
        "/codes"
    );
    let session = "SELECT id FROM sessions WHERE person = 'a1'";
    let app = p.app.clone();
    let now = crate::app::now();
    let typed = p.app.store.change(move |t| {
        use base64::Engine;
        let id: String = t.query_row(session, [], |r| r.get(0))?;
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&sealed)?;
        let secret = app.seal.open(&raw, &format!("codes:new:{id}"))?;
        Ok((sealed, signin::code::now_for_tests(&secret, now)))
    });
    let (sealed, typed) = typed.await.unwrap();
    assert_eq!(
        b.send("/codes", "/codes", &[("prompt", &sealed), ("code", &typed)])
            .await
            .to,
        "/password"
    );
    assert!(b.see("/password").await.body.contains("Set up on"));
    let mut thief = p.browser(AWAY);
    thief.sign_in("ana", "right password", "").await;
    assert_eq!(
        thief.send("/me", "/codes/remove", &[]).await.to,
        "/again?rd=/password",
        "the password alone does not remove them"
    );
}

#[tokio::test]
async fn from_the_configuration_to_the_owner() {
    let mut cfg = example();
    cfg.people = vec![crate::config::Listed {
        name: "root".into(),
        email: None,
        groups: vec!["admin".into()],
        password_hash_file: None,
    }];
    let p = porter_with(cfg).await;
    p.app.follow().await.unwrap();
    let link = crate::links::print(&p.app, "root", Purpose::NewPassword).await.unwrap();
    let page = link.strip_prefix("https://auth.example.org").unwrap();
    let mut b = p.browser(HOME);
    assert_eq!(b.sign_in("root", "", "").await.status, 403, "no password yet");
    let code = page.split_once("code=").unwrap().1;
    let new = "a long new password";
    b.send(page, "/reset", &[("code", code), ("password", new), ("again", new)])
        .await;
    assert_eq!(b.sign_in("root", new, "").await.status, 303);
    assert_eq!(
        b.see("/people").await.to,
        "/second?rd=https%3A//auth.example.org/people",
        "the owner, before a second factor"
    );
}
