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
async fn the_old_address_for_signing_out() {
    let p = porter().await;
    let mut b = p.browser(HOME);
    assert_eq!(b.see("/logout").await.to, "/signin");
    b.sign_in("ana", "right password", "").await;
    // Looking is not enough: any site can link to it.
    assert!(
        b.see("/logout?rd=https://evil.example.net/")
            .await
            .body
            .contains("Sign out?")
    );
    assert_eq!(b.see("/me").await.status, 200);
    assert_eq!(b.send("/logout", "/signout", &[]).await.to, "/signin");
    assert_eq!(b.see("/me").await.to.split('?').next(), Some("/signin"));
}

#[tokio::test]
async fn a_key_is_remembered_for_a_while() {
    let mut cfg = example();
    cfg.switching.remember = 3600;
    let p = porter_with(cfg).await;
    let mut b = p.browser(AWAY);
    b.sign_in("admin", "right password", "").await;
    b.sign_in("ana", "right password", "").await;
    let page = b.see("/accounts").await.body;
    let id = |name: &str| value(page.split(&format!("<strong>{name}</strong>")).nth(1).unwrap(), "id");
    let (admin, ana) = (id("admin"), id("ana"));

    // Never proved with a second factor: a password is not enough.
    assert_eq!(
        b.send("/accounts", "/accounts/switch", &[("id", &admin)]).await.status,
        403
    );

    p.sql("UPDATE sessions SET second_at = unixepoch() - 3000 WHERE person = 'c3'")
        .await;
    for _ in 0..2 {
        assert_eq!(
            b.send("/accounts", "/accounts/switch", &[("id", &admin)]).await.to,
            "/me"
        );
        b.send("/accounts", "/accounts/switch", &[("id", &ana)]).await;
    }
    // Had switching made it last longer, this would still let them in.
    p.sql("UPDATE sessions SET second_at = second_at - 700 WHERE person = 'c3'")
        .await;
    assert_eq!(
        b.send("/accounts", "/accounts/switch", &[("id", &admin)]).await.status,
        403
    );

    // It counts for the browser it was used in.
    p.sql("UPDATE sessions SET second_at = unixepoch() WHERE person = 'c3'")
        .await;
    let mut other = p.browser(AWAY);
    other.sign_in("admin", "right password", "").await;
    other.sign_in("ana", "right password", "").await;
    let page = other.see("/accounts").await.body;
    let theirs = value(page.split("<strong>admin</strong>").nth(1).unwrap(), "id");
    assert_eq!(
        other
            .send("/accounts", "/accounts/switch", &[("id", &theirs)])
            .await
            .status,
        403
    );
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
    assert!(page.body.contains("By admin") && page.body.contains("So admin can contact you more easily."));
    for g in &p.app.cfg.gives {
        assert!(
            !page.body.contains(&g.name) && !page.body.contains(&g.group),
            "invited as {}",
            g.name
        );
    }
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
    let made = eva.send(&join, "/join", &f).await;
    assert!(
        made.status == 200 && made.body.contains("Your name is <strong>"),
        "{}",
        made.body
    );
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

    // Oneself is not removed here, nor whoever the configuration names; whoever it named before is.
    p.sql("UPDATE people SET listed = 1 WHERE id = 'a1'").await;
    assert!(!o.see("/people/one?id=a1").await.body.contains("/people/remove"));
    o.send("/people/invite", "/people/remove", &[("id", "a1")]).await;
    o.send("/people/invite", "/people/pause", &[("id", "c3")]).await;
    o.send("/people/invite", "/people/remove", &[("id", &id)]).await;
    assert_eq!(eva.sign_in("eva", "another long one", "").await.status, 403);
    assert_eq!(p.browser(AWAY).sign_in("ana", "right password", "").await.to, "/me");
    assert_eq!(o.see("/people").await.status, 200);
    assert!(
        crate::owner::remove_here(&p.app, "ana", people::gone::How::Delete)
            .await
            .is_err()
    );
    p.sql("UPDATE people SET listed = 2, state = 'paused' WHERE id = 'a1'")
        .await;
    assert!(o.see("/people/one?id=a1").await.body.contains("/people/remove?id=a1"));
    assert!(
        crate::owner::remove_here(&p.app, "nobody", people::gone::How::Delete)
            .await
            .is_err()
    );
    crate::owner::remove_here(&p.app, "ana", people::gone::How::Delete)
        .await
        .unwrap();
    assert!(!o.see("/people").await.body.contains("one?id=a1"));
    let log = o.see("/people/log").await.body;
    assert!(
        log.contains("made an account") && !log.contains(&code),
        "no link in the log"
    );
}

/// An open browser is not enough to let somebody in, remove somebody or make a recovery link: only a fresh second
/// factor is, and what was filled in goes on with it.
#[tokio::test]
async fn the_owner_proves_it_again_and_loses_nothing() {
    let p = porter().await;
    let mut o = owner(&p).await;
    let page = o.see("/codes").await.body;
    let sealed = value(&page, "prompt");
    let typed = p.new_code(&sealed, "admin").await;
    let set = [("prompt", &sealed[..]), ("code", &typed[..])];
    assert_eq!(o.send("/codes", "/codes", &set).await.to, "/password");

    const OLD: &str = "UPDATE sessions SET second_at = unixepoch() - 400 WHERE person = 'c3';
        UPDATE codes SET last_step = 0 WHERE person = 'c3'";
    // The password alone, however fresh, does not count: only `second_at` is old here.
    p.sql(OLD).await;
    let invite = [
        ("name", "Film \"night\""),
        ("gives:films", "1"),
        ("one:films", "1"),
        ("days", "30"),
        ("places", "3"),
        ("wait", "1"),
    ];
    let asked = o.send("/people/invite", "/people/invite", &invite).await;
    assert!(asked.body.contains("Is it still you?") && !asked.body.contains("/join?code="));
    for kept in [
        "action=\"/people/invite\"",
        "name=\"name\" value=\"Film &quot;night&quot;\"",
        "name=\"gives:films\" value=\"1\"",
        "name=\"one:films\" value=\"1\"",
        "name=\"days\" value=\"30\"",
        "name=\"places\" value=\"3\"",
        "name=\"wait\" value=\"1\"",
    ] {
        assert!(asked.body.contains(kept), "{kept}: {}", asked.body);
    }
    let with = |code: &'static str| invite.iter().copied().chain([("code", code)]).collect::<Vec<_>>();
    let wrong = o.send("/people/invite", "/people/invite", &with("000000x")).await;
    assert!(wrong.status == 403 && wrong.body.contains("name=\"gives:films\"") && !wrong.body.contains("/join?code="));
    let form: Vec<_> = invite.iter().copied().chain([("code", &typed[..])]).collect();
    let made = o.send("/people/invite", "/people/invite", &form).await;
    assert!(made.body.contains("/join?code="), "{}", made.body);
    let list = o.see("/people").await;
    assert_eq!(list.status, 200, "still signed in, with the new cookies");
    assert!(list.body.contains("Film &quot;night&quot;") && list.body.contains("Places left: 3"));
    // Now it is fresh, for the next few minutes.
    let made = o.send("/people/one?id=a1", "/people/lost-key", &[("id", "a1")]).await;
    assert!(made.body.contains("/recover?code="));

    let id = value(list.body.split("/people/invite/link").nth(1).unwrap(), "id");
    p.sql(OLD).await;
    for (path, id) in [
        ("/people/new-password", "a1"),
        ("/people/lost-key", "a1"),
        ("/people/invite/link", &id[..]),
        ("/people/remove", "a1"),
    ] {
        let r = o.send("/people", path, &[("id", id), ("how", "archive")]).await;
        assert!(
            r.body.contains("Is it still you?") && !r.body.contains("?code="),
            "{path}"
        );
        assert!(r.body.contains(&format!("name=\"id\" value=\"{id}\"")), "{path}");
    }
    assert!(o.see("/people").await.body.contains("<strong>ana</strong>"));
    let mail = [("id", "a1"), ("email", "other@example.org")];
    let r = o.send("/people/email?id=a1", "/people/email", &mail).await;
    assert!(r.body.contains("Is it still you?") && r.body.contains("name=\"email\" value=\"other@example.org\""));
    // What asks for nothing: ending somebody's access.
    assert_eq!(
        o.send("/people", "/people/pause", &[("id", "a1")]).await.to,
        "/people/one?id=a1"
    );
    let form = [("id", "a1"), ("how", "archive"), ("code", &typed[..])];
    assert_eq!(o.send("/people", "/people/remove", &form).await.to, "/people");
    assert!(!o.see("/people").await.body.contains("one?id=a1"));
}

#[tokio::test]
async fn people_shows_what_is_missing() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1 WHERE id = 'a1'").await;
    let mut o = owner(&p).await;
    let row = |body: &str, name: &str| {
        let from = body
            .split(&format!("<strong>{name}</strong>"))
            .nth(1)
            .unwrap()
            .to_string();
        from.split("</li>").next().unwrap().to_string()
    };
    let (mail, needed, fact) = (
        "No confirmed email.",
        ">no second factor<",
        "No second factor, and nothing",
    );
    let list = o.see("/people").await.body;
    let (ana, admin) = (row(&list, "ana"), row(&list, "admin"));
    assert!(
        !ana.contains(mail) && ana.contains(fact) && !ana.contains(needed),
        "{ana}"
    );
    assert!(
        admin.contains(mail) && admin.contains(needed) && !admin.contains(fact),
        "{admin}"
    );
    p.sql("INSERT INTO codes (person, secret, created) SELECT id, x'00', 0 FROM people")
        .await;
    let list = o.see("/people").await.body;
    assert!(!list.contains(needed) && !list.contains(fact));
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
    // Whoever has that address may not be ana: the mail and the page say whose account asks.
    let asks = "The account \"ana\" at example.org";
    assert!(sent[before + 1].text.starts_with(asks), "{}", sent[before + 1].text);
    let page = p.browser(AWAY).see(&link).await.body;
    assert!(page.contains("<strong>new@example.org</strong>") && page.contains("<strong>ana</strong>"));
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
    let typed = p.new_code(&sealed, "ana").await;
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
async fn a_yubikey_types_its_codes() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    assert_ne!(
        b.see("/touch").await.status,
        200,
        "the password alone adds none from away"
    );
    p.sql("UPDATE people SET linked_at = unixepoch()").await;
    assert!(b.see("/touch").await.body.contains("Private ID"));

    let (private, key) = ("8792ebfe26cc", "ecde18dbe76fbd0c33330f1c354871db");
    let secret = signin::touch::secret(private, key).unwrap();
    let types = |plugged| signin::touch::for_tests("vvcccbdhtfgb", &secret, plugged, 1);
    let form = |private: &'static str, code: String| {
        [("private", private.to_string()), ("secret", key.into()), ("code", code)]
    };
    for (private, code) in [("87", types(1)), ("000000000000", types(1)), (private, "123456".into())] {
        let f = form(private, code);
        let f = f.each_ref().map(|(k, v)| (*k, &v[..]));
        let g = b.send("/touch", "/touch", &f).await;
        assert!(
            g.status == 403 && !g.body.contains(key),
            "and the secret is not on the page"
        );
    }
    let f = form(private, types(1));
    let f = f.each_ref().map(|(k, v)| (*k, &v[..]));
    assert_eq!(b.send("/touch", "/touch", &f).await.to, "/password");
    assert!(b.see("/password").await.body.contains("YubiKey vvcccbdhtfgb"));

    // In another browser: now the password is not enough, and each code opens once.
    let mut other = p.browser(AWAY);
    other.sign_in("ana", "right password", "").await;
    assert_eq!(other.see("/password").await.to, "/again?rd=/password");
    let page = other.see("/again?rd=/password").await.body;
    assert!(page.contains("name=\"code\"") && !page.contains("name=\"password\""));
    assert_eq!(other.send("/again", "/again", &[("code", &types(1))]).await.status, 403);
    assert_eq!(
        other.send("/again", "/again", &[("code", &types(2))]).await.to,
        "/password"
    );
    let mut thief = p.browser(AWAY);
    thief.sign_in("ana", "right password", "").await;
    assert_eq!(thief.send("/again", "/again", &[("code", &types(2))]).await.status, 403);
    assert_eq!(
        thief.send("/me", "/touch/remove", &[("id", "vvcccbdhtfgb")]).await.to,
        "/again?rd=/password"
    );
    let gone = other
        .send("/password", "/touch/remove", &[("id", "vvcccbdhtfgb")])
        .await;
    assert_eq!(gone.to, "/password");
    assert!(!other.see("/password").await.body.contains("YubiKey vvcccbdhtfgb"));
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

/// Two factors for an app, unless the owner says a password is enough; and then only for what they ticked.
#[tokio::test]
async fn a_password_is_enough() {
    let mut cfg = example();
    cfg.rules = serde_json::from_value(serde_json::json!({"default_policy": "deny", "rules": [
        {"domain": "photos.example.org", "policy": "two_factor", "subject": "group:films"},
        {"domain": "router.example.org", "policy": "two_factor", "subject": ["group:admin", "group:other"]},
        {"domain": "bank.example.org", "policy": "two_factor"},
    ]}))
    .unwrap();
    let p = porter_with(cfg).await;
    let mut o = owner(&p).await;
    let mut b = p.browser(AWAY);
    b.sign_in("bob", "right password", "").await;
    let one = "/people/one?id=b2";
    o.send(one, "/people/opens", &[("id", "b2"), ("gives:films", "1")])
        .await;
    assert_ne!(b.open(PHOTOS).await.status, 200, "both, unless said otherwise");
    let form = [("id", "b2"), ("gives:films", "1"), ("one:films", "1")];
    o.send(one, "/people/opens", &form).await;
    assert_eq!(b.open(PHOTOS).await.status, 200);
    assert_ne!(
        b.open(ROUTER).await.status,
        200,
        "from the configuration: as strict as before"
    );
    let bank = "https://bank.example.org/";
    assert_ne!(b.open(bank).await.status, 200, "a rule for everybody");
    o.send(one, "/people/opens", &[("id", "b2"), ("gives:films", "1")])
        .await;
    assert_ne!(b.open(PHOTOS).await.status, 200, "and back, for a session that is open");
    // The same for what the configuration gave, but never for an owner.
    o.send(one, "/people/opens", &[("id", "b2"), ("one:other", "1")]).await;
    assert_eq!(b.open(ROUTER).await.status, 200);
    p.app.follow().await.unwrap();
    assert!(o.see(one).await.body.contains("name=\"one:other\" value=\"1\" checked"));
    o.send(one, "/people/opens", &[("id", "b2")]).await;
    assert_ne!(b.open(ROUTER).await.status, 200);
    let mine = o.see("/people/one?id=c3").await.body;
    assert!(mine.contains("<strong>admin</strong>") && !mine.contains("one:admin"));
    o.send(one, "/people/opens", &[("id", "c3"), ("one:admin", "1")]).await;
    let eased = |t: &store::Transaction| Ok(t.query_row("SELECT sum(one_ok) FROM groups", [], |r| r.get::<_, i64>(0))?);
    assert_eq!(p.app.store.change(eased).await.unwrap(), 0);

    // The same on an invite.
    let form = [("name", "Eva"), ("gives:films", "1"), ("days", "7"), ("one:films", "1")];
    let made = o.send("/people/invite", "/people/invite", &form).await.body;
    let link = link_in(&made, "join");
    let code = link.split('=').nth(1).unwrap().to_string();
    let pw = "a long password";
    let form = [("code", &code[..]), ("name", "eva"), ("password", pw), ("again", pw)];
    let mut eva = p.browser(AWAY);
    eva.send(&link, "/join", &form).await;
    eva.sign_in("eva", pw, "").await;
    assert_eq!(eva.open(PHOTOS).await.status, 200);
}

/// An invite only remembers which account is meant; it is somebody's when they have made theirs.
#[tokio::test]
async fn an_invite_for_an_account_they_had() {
    let key = std::env::temp_dir().join(format!("porter-{}-inside", std::process::id()));
    std::fs::write(&key, "k".repeat(64)).unwrap();
    let mut cfg = example();
    cfg.inside = Some(crate::config::Inside {
        listen: "127.0.0.1:1".parse().unwrap(),
        key_file: key.clone(),
        groups: vec!["films".into()],
    });
    let p = porter_with(cfg).await;
    std::fs::remove_file(&key).unwrap();
    let mut o = owner(&p).await;
    let page = "/people/invite";
    assert!(!o.see(page).await.body.contains("known_as"), "nothing to choose from");
    *p.app.accounts.lock().unwrap() = ::inside::Accounts {
        app: "Films".into(),
        free: vec!["Old Eva".into()],
        has: [("bob".into(), "Bobby".into())].into(),
    };
    let choose = o.see(page).await.body;
    assert!(choose.contains("Old Eva") && choose.contains("Their account in Films"));
    let form = |account, group| {
        [
            ("name", "Eva"),
            (group, "1"),
            ("days", "7"),
            ("places", "5"),
            ("known_as", account),
        ]
    };
    for (account, group) in [("Old Eva", "gives:none"), ("Somebody", "gives:films")] {
        let r = o.send(page, page, &form(account, group)).await.body;
        assert!(!r.contains("/join?"), "{account} {group}");
    }
    // Who has one sees which, and has nothing to choose.
    let bob = "/people/one?id=b2";
    let has = o.see(bob).await.body;
    assert!(has.contains("Account in Films") && has.contains("Bobby"));
    assert!(!has.contains("known_as") && !has.contains("Old Eva"));
    let made = o.send(page, page, &form("Old Eva", "gives:films")).await.body;
    assert!(
        !o.see(page).await.body.contains("Old Eva"),
        "meant for somebody already"
    );
    let link = link_in(&made, "join");
    let whose = |t: &store::Transaction| {
        let q = "SELECT name FROM people WHERE known_as = 'Old Eva'";
        Ok(t.query_row(q, [], |r| r.get::<_, String>(0)).ok())
    };
    assert_eq!(p.app.store.change(whose).await.unwrap(), None, "a link is nobody's yet");
    let code = link.split('=').nth(1).unwrap().to_string();
    let pw = "a long password";
    let form = [("code", &code[..]), ("name", "eva"), ("password", pw), ("again", pw)];
    p.browser(AWAY).send(&link, "/join", &form).await;
    assert_eq!(p.app.store.change(whose).await.unwrap().as_deref(), Some("eva"));
    let next = p.browser(AWAY).see(&link).await.status;
    assert_eq!(next, 404, "for one person only, whatever the places");
}
