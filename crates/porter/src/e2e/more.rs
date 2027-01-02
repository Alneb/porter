// SPDX-License-Identifier: AGPL-3.0-or-later
//! The log and who hears of it, signing out everywhere, leaving, and bugs that came back to be tested.

use std::sync::Mutex;

use axum::routing::post;

use super::*;

/// Keeps what was posted to it: an app that wants to hear of sign-outs, or the owner's notices.
async fn listener() -> (String, Arc<Mutex<Vec<String>>>) {
    let got = Arc::new(Mutex::new(Vec::new()));
    let keep = got.clone();
    let app = Router::new().route(
        "/hear",
        post(move |body: String| async move { keep.lock().unwrap().push(body) }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hear", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await });
    (url, got)
}

/// Until something was posted.
async fn heard(got: &Mutex<Vec<String>>, n: usize) -> Vec<String> {
    for _ in 0..200 {
        if got.lock().unwrap().len() >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    got.lock().unwrap().clone()
}

/// Everybody who waits or is about to: as the loop at the program's start does.
async fn tell(p: &Porter) {
    while crate::tell::next(&p.app).await.unwrap() {}
    while crate::tell::ring(&p.app).await.unwrap() {}
    while crate::goodbye::next(&p.app).await.unwrap() {}
}

/// Somebody who came with an invite.
async fn guest(p: &Porter) {
    p.sql(
        "INSERT INTO invites (id, label, groups, places, ask, by, created, until) VALUES ('i1', 'Film night', 'films', 0, 0, 'c3', 0, 0);
         INSERT INTO people (id, name, email, email_ok, password, state, invite, created)
           SELECT 'g1', 'gus', 'gus@example.net', 1, password, 'active', 'i1', 0 FROM people WHERE id = 'a1';
         INSERT INTO groups (person, name) VALUES ('g1', 'films')",
    )
    .await;
}

#[tokio::test]
async fn the_log_by_person_and_kind() {
    let p = porter().await;
    let mut o = owner(&p).await;
    let mut ana = p.browser(AWAY);
    ana.sign_in("ana", "wrong password", "").await;
    ana.sign_in("ana", "right password", "").await;
    let all = o.see("/people/log").await.body;
    assert!(all.contains("signed in with a password") && all.contains("wrong name or password"));
    let hers = o.see("/people/log?kind=signin&id=a1").await.body;
    assert!(hers.contains("signed in with a password") && !hers.contains("wrong name or password"));
    assert!(!hers.contains("<td data-l=\"Who\">admin"), "only hers");
    p.sql(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 150)
         INSERT INTO log (at, who, kind, what) SELECT i, 'b2', 'apps', 'thing ' || i || '.' FROM n",
    )
    .await;
    let first = o.see("/people/log?kind=apps").await.body;
    assert!(first.contains("thing 150.") && first.contains("thing 51.") && !first.contains("thing 50."));
    let older = first.split("before=").nth(1).unwrap().split('"').next().unwrap();
    let next = o.see(&format!("/people/log?kind=apps&before={older}")).await.body;
    assert!(next.contains("thing 50.") && next.contains("thing 1.") && !next.contains("before="));
}

#[tokio::test]
async fn the_owner_hears_only_what_needs_them() {
    let (url, got) = listener().await;
    let mut cfg = example();
    cfg.notify_url = Some(url);
    let p = porter_with(cfg).await;
    p.browser(AWAY).sign_in("ana", "right password", "").await;
    p.sql("INSERT INTO log (at, who, kind, what, ring) VALUES (unixepoch(), 'a1', 'people', 'made x, seen by b2', 1)")
        .await;
    tell(&p).await;
    let sent = heard(&got, 1).await;
    assert!(
        sent.len() == 1 && sent[0].contains("ana") && sent[0].contains("bob"),
        "{sent:?}: names, not ids"
    );
    // The same again within the hour is one notice.
    p.app
        .store
        .change(|t| {
            for _ in 0..3 {
                store::ring(t, 5000, "a1", store::Kind::Refused, "too many wrong passwords", AWAY)?;
            }
            let rings: i64 = t.query_row("SELECT count(*) FROM log WHERE ring AND at = 5000", [], |r| r.get(0))?;
            assert_eq!(rings, 1);
            Ok(())
        })
        .await
        .unwrap();
    // The owner's own account in a new browser.
    let count = "SELECT count(*) FROM log WHERE ring AND who = 'c3'";
    owner(&p).await;
    let rings: i64 = p
        .app
        .store
        .change(move |t| Ok(t.query_row(count, [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(rings, 1);
}

#[tokio::test]
async fn signing_out_everywhere_reaches_the_apps() {
    let (url, got) = listener().await;
    let mut cfg = with_apps().await.app.cfg.clone();
    cfg.openid.as_mut().unwrap().clients[0].logout = Some(url);
    let p = porter_with(cfg).await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let mut phone = p.browser(AWAY);
    phone.sign_in("ana", "right password", "").await;
    let page = b.app("photos", "").await;
    // Only one account here: nothing to choose.
    let to = b.see(&page).await.to;
    let (_, tokens) = p.redeem("photos", &to).await;
    assert_eq!(p.whose(&tokens).await, "ana");
    assert!(b.see("/everywhere").await.body.contains("photos"));
    assert_eq!(b.send("/everywhere", "/everywhere", &[]).await.to, "/signin");
    assert_eq!(b.see("/me").await.to, "/signin");
    assert_eq!(phone.see("/me").await.to, "/signin");
    tell(&p).await;
    let sent = heard(&got, 1).await;
    let token = sent[0].strip_prefix("logout_token=").expect("one form field");
    use base64::Engine;
    let part = |n: usize| {
        let raw = token.split('.').nth(n).unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw).unwrap();
        serde_json::from_slice::<serde_json::Value>(&raw).unwrap()
    };
    let (head, said) = (part(0), part(1));
    assert_eq!(
        (&head["typ"], &said["sub"], &said["aud"]),
        (&"logout+jwt".into(), &"a1".into(), &"photos".into())
    );
    assert!(said["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());
    assert!(said.get("nonce").is_none(), "forbidden there");
    assert_eq!(sent.len(), 1, "once");
}

#[tokio::test]
async fn an_app_that_is_down_is_told_three_times_at_most() {
    let mut cfg = with_apps().await.app.cfg.clone();
    cfg.openid.as_mut().unwrap().clients[0].logout = Some("http://127.0.0.1:9/hear".into());
    let p = porter_with(cfg).await;
    p.sql("INSERT INTO goodbyes (person) VALUES ('a1')").await;
    for left in [1, 1, 0] {
        p.sql("UPDATE goodbyes SET next = 0").await;
        assert!(crate::goodbye::next(&p.app).await.unwrap());
        let q = "SELECT count(*) FROM goodbyes";
        let n: i64 = p
            .app
            .store
            .change(move |t| Ok(t.query_row(q, [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(n, left);
    }
}

#[tokio::test]
async fn an_app_that_heard_is_not_told_again_because_another_is_down() {
    let (url, got) = listener().await;
    let mut cfg = with_apps().await.app.cfg.clone();
    let clients = &mut cfg.openid.as_mut().unwrap().clients;
    clients[0].logout = Some(url);
    clients[1].logout = Some("http://127.0.0.1:9/hear".into());
    let p = porter_with(cfg).await;
    p.sql("INSERT INTO goodbyes (person) VALUES ('a1')").await;
    for _ in 0..3 {
        assert!(crate::goodbye::next(&p.app).await.unwrap());
        p.sql("UPDATE goodbyes SET next = 0").await;
    }
    assert!(!crate::goodbye::next(&p.app).await.unwrap(), "three times");
    assert_eq!(got.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_notice_waits_until_the_notifier_takes_it() {
    let mut cfg = porter().await.app.cfg.clone();
    cfg.notify_url = Some("http://127.0.0.1:9/hear".into());
    let p = porter_with(cfg).await;
    p.sql(
        "INSERT INTO log (at, who, kind, what, ring)
         VALUES (unixepoch(), 'a1', 'people', 'waits', 1), (unixepoch() - 7200, 'a1', 'people', 'old news', 1)",
    )
    .await;
    while crate::tell::next(&p.app).await.unwrap() {}
    for _ in 0..2 {
        assert!(crate::tell::ring(&p.app).await.is_err(), "still there");
    }
    p.sql("UPDATE log SET told = 2 WHERE what = 'waits'").await;
    assert!(!crate::tell::ring(&p.app).await.unwrap(), "nobody needs old news");
}

#[tokio::test]
async fn a_cookie_does_not_last_for_a_session_that_is_over() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    p.sql("UPDATE sessions SET kept = 1, until = 5").await;
    let last = p.app.store.change(|t| {
        let lasts = signin::session::Lasts {
            whole: 1000,
            idle: 1000,
            kept: false,
        };
        let browser: String = t.query_row("SELECT id FROM browsers", [], |r| r.get(0))?;
        t.execute(
            "UPDATE browsers SET main = ?1 WHERE id = ?2",
            store::params![store::hash("m"), browser],
        )?;
        Ok(signin::session::begin(t, Some("m"), "b2", false, lasts, "", 10)?.until)
    });
    assert_eq!(last.await.unwrap(), None);
}

#[tokio::test]
async fn leaving_is_for_guests_and_final() {
    let p = porter().await;
    guest(&p).await;
    let mut ana = p.browser(AWAY);
    ana.sign_in("ana", "right password", "").await;
    assert!(!ana.see("/me").await.body.contains("/leave"));
    assert_eq!(ana.see("/leave").await.to, "/me", "in the configuration, not here");
    ana.send("/me", "/leave", &[]).await;
    assert_eq!(ana.see("/me").await.status, 200);
    let mut gus = p.browser(AWAY);
    gus.sign_in("gus", "right password", "").await;
    assert!(gus.see("/me").await.body.contains("/leave"));
    p.sql("UPDATE sessions SET first_at = first_at - 86400").await;
    assert_eq!(gus.see("/leave").await.to, "/again?rd=/leave", "proved again first");
    p.sql("UPDATE sessions SET first_at = first_at + 86400").await;
    let g = gus.send("/leave", "/leave", &[]).await;
    assert!(g.status == 200 && g.body.contains("Your account is deleted"));
    assert_eq!(gus.see("/me").await.to, "/signin");
    assert_eq!(gus.sign_in("gus", "right password", "").await.status, 403);
    let q = "SELECT (SELECT count(*) FROM people WHERE email = 'gus@example.net') + (SELECT count(*) FROM groups WHERE person = 'g1')";
    let left: i64 = p
        .app
        .store
        .change(move |t| Ok(t.query_row(q, [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(left, 0);
    let log = owner(&p).await.see("/people/log?kind=people").await.body;
    assert!(log.contains("deleted their own account"));
}

#[tokio::test]
async fn health_says_whether_it_works() {
    let p = porter().await;
    let g = p.browser(AWAY).see("/health").await;
    assert_eq!((g.status.as_u16(), &g.body[..]), (200, "ok"));
}

// ── bugs that must not come back ────────────────────────────────────────────

#[tokio::test]
async fn a_change_begun_before_everything_ended_does_not_win() {
    let p = porter().await;
    let mut thief = p.browser(AWAY);
    thief.sign_in("ana", "right password", "").await;
    let q = "SELECT id FROM sessions WHERE person = 'a1'";
    let session: String = p
        .app
        .store
        .change(move |t| Ok(t.query_row(q, [], |r| r.get(0))?))
        .await
        .unwrap();
    let act = crate::act::Act {
        app: p.app.clone(),
        who: "a1".into(),
        session,
        place: AWAY.into(),
        now: crate::app::now(),
        lang: web::Lang::En,
    };
    p.sql("DELETE FROM sessions").await;
    let done = p.app.store.change(move |t| act.still(t)).await;
    assert!(done.unwrap_err().is::<crate::act::Ended>());
}

/// Set once, saved again as it stands: the same day. Over since midnight: a save does not bring them back.
#[tokio::test]
async fn an_end_date_stays_where_it_is() {
    let p = porter().await;
    guest(&p).await;
    let mut o = owner(&p).await;
    let one = "/people/one?id=g1";
    let until = "SELECT until FROM people WHERE id = 'g1'";
    let read = || async {
        p.app
            .store
            .change(move |t| Ok(t.query_row(until, [], |r| r.get::<_, i64>(0))?))
            .await
            .unwrap()
    };
    let day = web::people::iso(crate::app::now() + 400 * store::DAY);
    let form = [("id", "g1"), ("gives:films", "1"), ("until", &day[..])];
    o.send(one, "/people/opens", &form).await;
    let first = read().await;
    let page = o.see(one).await.body;
    assert!(page.contains(&format!("value=\"{day}\"")), "the day that was chosen");
    o.send(one, "/people/opens", &form).await;
    assert_eq!(read().await, first);
}

#[tokio::test]
async fn an_expired_token_takes_no_place() {
    let p = porter().await;
    p.sql(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50)
         INSERT INTO tokens SELECT 't' || i, CAST(i AS BLOB), 'a1', 'x', 'photos.example.org', '', 0, 0, 0, 0, 0, 5, NULL, 0 FROM n",
    )
    .await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    p.sql("UPDATE sessions SET second_at = first_at").await;
    let form = [("name", "Phone"), ("hosts", "photos.example.org"), ("days", "30")];
    assert!(b.send("/tokens/new", "/tokens/new", &form).await.body.contains("lk_"));
}

#[tokio::test]
async fn a_token_is_renewed() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1 WHERE id = 'a1'").await;
    let mut b = p.browser(AWAY);
    let page = "/tokens/renew?id=0123456789ab";
    let signin = b.see(page).await.to;
    assert!(
        signin.starts_with("/signin?rd=") && signin.contains("renew"),
        "{signin}"
    );
    b.sign_in("ana", "right password", "").await;
    p.sql("UPDATE sessions SET second_at = first_at").await;
    let form = [("name", "Phone"), ("hosts", "photos.example.org"), ("days", "30")];
    let made = b.send("/tokens/new", "/tokens/new", &form).await.body;
    let token = made[made.find("lk_").unwrap()..].split('"').next().unwrap().to_string();
    p.sql("UPDATE tokens SET id = '0123456789ab'").await;
    let token = token.replacen(&token[3..15], "0123456789ab", 1);
    let ask = || {
        let r = axum::http::Request::builder()
            .uri("/tokens/_/verify")
            .header("x-real-ip", AWAY)
            .header("x-latchkey-token", &token)
            .header("x-original-url", "https://photos.example.org/")
            .header("x-original-method", "GET");
        p.send(r, String::new())
    };
    assert_eq!(ask().await.status, 204);
    p.sql("UPDATE tokens SET until = unixepoch() - 60").await;
    assert_eq!(ask().await.status, 401, "ended");
    assert!(b.see("/tokens").await.body.contains(", ended"));

    let form = [("id", "0123456789ab"), ("days", "90")];
    let old = b.go("POST", "/tokens/renew", super::ORIGIN, &form).await;
    assert_eq!(old.status, 403, "without the page's own token");
    for days in ["0", "366", "x"] {
        let g = b.send(page, "/tokens/renew", &[form[0], ("days", days)]).await;
        assert_eq!(g.status, 403, "{days}");
    }
    assert_eq!(ask().await.status, 401);

    // A second factor, and lately.
    p.sql("UPDATE sessions SET second_at = NULL").await;
    let g = b.see(page).await.to;
    assert!(g.starts_with("/second?rd=") && g.contains("renew"), "{g}");
    p.sql("UPDATE sessions SET second_at = 0, first_at = 0").await;
    let g = b.see(page).await.to;
    assert!(g.starts_with("/again?rd=") && g.contains("renew"), "{g}");
    p.sql("UPDATE sessions SET first_at = unixepoch(), second_at = unixepoch()")
        .await;

    // Somebody else's is as if it were not there.
    let mut other = p.browser(AWAY);
    other.sign_in("admin", "right password", "").await;
    p.sql("UPDATE sessions SET second_at = first_at").await;
    assert_eq!(other.see(page).await.to, "/tokens");
    let before = p.letters().await.len();
    let sent = other.send("/tokens/new", "/tokens/renew", &form).await;
    assert!(sent.to == "/tokens" && ask().await.status == 401);

    assert_eq!(b.send(page, "/tokens/renew", &form).await.to, "/tokens");
    assert_eq!(ask().await.status, 204, "the same token again");
    let mails = p.letters().await;
    assert_eq!(mails.len(), before + 1);
}

#[tokio::test]
async fn people_hear_that_tokens_end() {
    let p = porter().await;
    p.sql(
        "UPDATE people SET email_ok = 1, lang = 'es' WHERE id = 'a1';
         INSERT INTO backup_emails (person, email, ok) VALUES ('a1', 'spare@example.net', 1), ('a1', 'no@example.net', 0);
         INSERT INTO tokens (id, hash, person, name, hosts, paths, read_only, home_only, basic, identity, created, until)
         SELECT i, CAST(i AS BLOB), who, name, 'photos.example.org', '', 0, 0, 0, 0, 0, until FROM (
           SELECT '1' AS i, 'a1' AS who, 'Phone' AS name, 1000000 AS until
           UNION ALL SELECT '2', 'a1', 'Feeds', 1200000 UNION ALL SELECT '3', 'b2', 'Silent', 1000000)",
    )
    .await;
    const DAY: i64 = store::DAY;
    let at = |now: i64| crate::app_tokens::remind(&p.app, now);
    at(1_000_000 - 8 * DAY).await.unwrap();
    assert!(p.letters().await.is_empty(), "too early");
    at(1_000_000 - 7 * DAY).await.unwrap();
    at(1_000_000 - 7 * DAY + 3600).await.unwrap();
    let all = p.letters().await;
    assert_eq!(all.len(), 2, "once, to both confirmed addresses; bob has none");
    assert!(
        all[0].subject.contains("caduca pronto"),
        "in the language of the pages they saw"
    );
    assert!(all[0].text.contains("Phone: ") && all[0].text.contains("/tokens/renew?id=1\n"));
    at(1_000_000 - 3600).await.unwrap();
    assert_eq!(p.letters().await.len(), 4, "the day before, both tokens in one mail");
    let last = p.letters().await.pop().unwrap().text;
    assert!(
        last.contains("Phone: ") && last.contains("Feeds: ") && last.contains("/tokens\n"),
        "{last}"
    );
    p.sql("UPDATE people SET email_ok = 1 WHERE id = 'b2'").await;
    at(1_000_000 - 1800).await.unwrap();
    assert_eq!(p.letters().await.len(), 5, "bob, once there is an address for it");
    at(1_000_001).await.unwrap();
    assert_eq!(p.letters().await.len(), 5);
}

/// Two accounts in one browser: both stay known in it, and each keeps its own end.
#[tokio::test]
async fn one_browser_two_accounts() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1").await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let form = [("name", "bob"), ("password", "right password")];
    let g = b.send("/signin", "/signin", &form).await;
    let main = g.set.iter().find(|c| c.starts_with(MAIN)).unwrap();
    assert!(main.contains("Max-Age="), "ana asked to be kept: {main}");
    let before = p.letters().await.len();
    b.sign_in("ana", "right password", "").await;
    assert_eq!(p.letters().await.len(), before, "this browser is not new to ana");
}

/// nginx cannot encode it: the site's own `&` and `rd` belong to the address.
#[tokio::test]
async fn a_refused_address_is_taken_whole() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    b.sign_in("bob", "right password", "").await;
    let g = b.see("/refused?rd=https://photos.example.org/a?x=1&y=2&rd=3").await;
    assert_eq!(g.status, 403);
    assert!(
        g.body.contains(&encode("https://photos.example.org/a?x=1&y=2&rd=3")),
        "{}",
        g.body
    );
}

#[tokio::test]
async fn a_path_with_letters_as_they_are() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let r = Request::builder()
        .uri("/api/authz/auth-request")
        .header("x-real-ip", AWAY)
        .header("x-original-url", "https://photos.example.org/Música/x".as_bytes())
        .header("x-original-method", "GET")
        .header("cookie", format!("{SITE}={}", b.jar[SITE]));
    assert_eq!(p.send(r, String::new()).await.status, 200);
}

/// Somebody from the configuration: the owner adds to what they open, and a start does not undo it.
#[tokio::test]
async fn ticking_groups_for_somebody_in_the_configuration() {
    let p = porter().await;
    let mut o = owner(&p).await;
    let groups = |id: &'static str| {
        let q = "SELECT coalesce(group_concat(name, ' ' ORDER BY name), '') FROM groups WHERE person = ?1";
        p.app
            .store
            .change(move |t| Ok(t.query_row(q, [id], |r| r.get::<_, String>(0))?))
    };
    let one = "/people/one?id=b2";
    let page = o.see(one).await.body;
    assert!(
        page.contains("From the configuration")
            && page.contains("<strong>other</strong>")
            && !page.contains("name=\"until\"")
    );
    let form = [
        ("id", "b2"),
        ("gives:films", "1"),
        ("gives:admin", "1"),
        ("until", "2030-01-01"),
    ];
    o.send(one, "/people/opens", &form).await;
    assert_eq!(groups("b2").await.unwrap(), "films other");
    let end = |t: &store::Transaction| {
        let q = "SELECT until FROM people WHERE id = 'b2'";
        Ok(t.query_row(q, [], |r| r.get::<_, Option<i64>>(0))?)
    };
    assert_eq!(
        p.app.store.change(end).await.unwrap(),
        None,
        "said in the configuration"
    );
    o.send(one, "/people/opens", &[("id", "b2")]).await;
    assert_eq!(groups("b2").await.unwrap(), "other");

    // Given by the configuration as well: no tick, and a form cannot take it away. Nothing asks for more there, so there is nothing to ease.
    p.sql("INSERT INTO groups (person, name, listed) VALUES ('b2', 'series', 1)")
        .await;
    let page = o.see(one).await.body;
    assert!(page.contains("<strong>series</strong>") && !page.contains("gives:series"));
    for form in [
        &[("id", "b2")][..],
        &[("id", "b2"), ("gives:series", "1"), ("one:series", "1")],
    ] {
        o.send(one, "/people/opens", form).await;
        assert_eq!(groups("b2").await.unwrap(), "other series");
    }
    let eased = |t: &store::Transaction| Ok(t.query_row("SELECT sum(one_ok) FROM groups", [], |r| r.get::<_, i64>(0))?);
    assert_eq!(p.app.store.change(eased).await.unwrap(), 0);

    // Not the owner's own accounts.
    assert!(!o.see("/people/one?id=c3").await.body.contains("/people/opens"));
    o.send(one, "/people/opens", &[("id", "c3"), ("gives:films", "1")])
        .await;
    assert_eq!(groups("c3").await.unwrap(), "admin");
}

#[tokio::test]
async fn the_icon() {
    let p = porter().await;
    let mut b = p.browser(AWAY);
    assert!(b.see("/signin").await.body.contains("href=\"/icon.svg\""));
    for path in ["/icon.svg", "/icon.png", "/favicon.ico"] {
        assert_eq!(b.see(path).await.status, 200, "{path}");
    }
}

#[tokio::test]
async fn a_backup_email() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1").await;
    let mut b = p.browser(HOME);
    b.sign_in("ana", "right password", "").await;
    let at = "/email/backup";
    assert_eq!(
        b.send(at, at, &[("email", "ANA@example.net")]).await.status,
        403,
        "the main one"
    );
    let before = p.letters().await.len();
    assert_eq!(b.send(at, at, &[("email", "ana@else.example")]).await.status, 200);
    let sent = p.letters().await;
    let to: Vec<_> = sent[before..].iter().map(|l| &l.to[..]).collect();
    assert_eq!(to, ["ana@example.net", "ana@else.example"], "a warning, and the link");
    assert!(sent[before + 1].text.contains("\"ana\""), "whose account");
    let link = link_in(&sent[before + 1].text, "confirm-backup");
    let code = link.split('=').nth(1).unwrap().to_string();

    // It gets nothing before it has answered, and its link is good for nothing else.
    p.browser(AWAY)
        .send("/forgot", "/forgot", &[("name", "ana@else.example")])
        .await;
    assert_eq!(p.letters().await.len(), before + 2);
    assert_eq!(b.see(&format!("/confirm?code={code}")).await.status, 404);
    assert_eq!(b.see(&link).await.status, 200);
    assert_eq!(b.send(&link, "/confirm-backup", &[("code", &code)]).await.status, 200);
    assert_eq!(b.see(&link).await.status, 404, "once");

    // Now the same link goes to both, and nobody signs in with it.
    p.browser(AWAY)
        .send("/forgot", "/forgot", &[("name", "ana@else.example")])
        .await;
    let sent = p.letters().await;
    let resets: Vec<_> = sent.iter().filter(|l| l.text.contains("/reset?code=")).collect();
    assert_eq!(resets.len(), 2);
    assert_eq!(resets[0].text, resets[1].text);
    let mut no = p.browser(AWAY);
    no.sign_in("ana@else.example", "right password", "").await;
    assert_eq!(no.see("/me").await.to, "/signin");

    // Somebody else's main address stands for them, though it is a backup of ana's.
    p.sql("INSERT INTO backup_emails VALUES ('a1', 'bob@example.net', 1)")
        .await;
    p.browser(AWAY)
        .send("/forgot", "/forgot", &[("name", "bob@example.net")])
        .await;
    assert_eq!(p.letters().await.last().unwrap().to, "bob@example.net");
    assert_eq!(p.letters().await.len(), sent.len() + 1);

    // Three at most, and one that is taken out gets nothing more: the link on its way is void.
    b.send(at, at, &[("email", "third@example.org")]).await;
    assert_eq!(b.send(at, at, &[("email", "fourth@example.org")]).await.status, 403);
    b.send("/about", "/email/backup/remove", &[("email", "ana@else.example")])
        .await;
    let reset = link_in(&resets[0].text, "reset");
    assert_eq!(b.see(&reset).await.status, 404);
    let page = b.see("/about").await.body;
    assert!(!page.contains("ana@else.example") && page.contains("bob@example.net"));

    // From away, with only a password: not without a code from the mailbox.
    let mut away = p.browser(AWAY);
    away.sign_in("ana", "right password", "").await;
    assert_eq!(away.see(at).await.to, "/mailed?rd=/email/backup");
    let sent = away.send("/about", at, &[("email", "thief@example.org")]).await;
    assert_eq!(sent.to, "/mailed?rd=/email/backup");
    away.send("/about", "/email/backup/remove", &[("email", "bob@example.net")])
        .await;
    let page = b.see("/about").await.body;
    assert!(!page.contains("thief@example.org") && page.contains("bob@example.net"));
}

/// Whoever has only a password needs their mailbox too, to change the address or set up a second factor from away.
#[tokio::test]
async fn a_code_from_the_mailbox() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1").await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let at = "/mailed?rd=/email";
    assert_eq!(b.see("/email").await.to, at);
    assert_eq!(b.see("/codes").await.to, "/mailed?rd=/codes");
    let before = p.letters().await.len();
    let form = [("email", "new@example.org")];
    assert_eq!(b.send("/me", "/email", &form).await.to, at);
    assert_eq!(p.letters().await.len(), before, "nothing was sent to the new one");

    assert_eq!(b.send(at, "/mailed", &[("rd", "/email")]).await.status, 200);
    let letter = p.letters().await.pop().unwrap();
    assert_eq!(letter.to, "ana@example.net");
    let digits = |w: &&str| w.len() == 8 && w.bytes().all(|c| c.is_ascii_digit());
    let code = letter.text.split_whitespace().find(digits).unwrap().to_string();
    let wrong = if code == "00000000" { "00000001" } else { "00000000" };
    let g = b.send(at, "/mailed", &[("rd", "/email"), ("code", wrong)]).await;
    assert_eq!(g.status, 403);

    // Good in the session that asked, and once.
    let mut other = p.browser(AWAY);
    other.sign_in("ana", "right password", "").await;
    let right = [("rd", "/email"), ("code", &code[..])];
    assert_eq!(other.send(at, "/mailed", &right).await.status, 403);
    assert_eq!(b.send(at, "/mailed", &right).await.to, "/email");
    assert_eq!(b.send(at, "/mailed", &right).await.status, 403);
    assert_eq!(b.send("/email", "/email", &form).await.status, 200);
    assert_eq!(p.letters().await.last().unwrap().to, "new@example.org");
    assert_eq!(b.see("/codes").await.status, 200);
    assert_eq!(other.see("/codes").await.to, "/mailed?rd=/codes");
    p.sql("UPDATE mailed SET given = given - 900").await;
    assert_eq!(
        b.see("/codes").await.to,
        "/mailed?rd=/codes",
        "for a quarter of an hour"
    );
}

/// Nobody to ask: their password is all they have.
#[tokio::test]
async fn a_first_address_takes_only_the_password() {
    let p = porter().await;
    p.sql("UPDATE people SET email = NULL").await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let form = [("email", "new@example.org")];
    assert_eq!(b.send("/email", "/email", &form).await.status, 200);
    assert_eq!(p.letters().await.last().unwrap().to, "new@example.org");
    assert_eq!(b.see("/codes").await.status, 403);
    let rung = |t: &store::Transaction| {
        let q = "SELECT count(*) FROM log WHERE ring AND what LIKE 'gave a first email%'";
        Ok(t.query_row(q, [], |r| r.get::<_, i64>(0))?)
    };
    assert_eq!(p.app.store.change(rung).await.unwrap(), 1, "the owner hears of it");
}

/// Sent to set up codes by an app: after the code from the mailbox they are still on the way there.
#[tokio::test]
async fn the_app_is_not_lost_on_the_way() {
    let p = porter().await;
    p.sql("UPDATE people SET email_ok = 1").await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    let page = format!("/codes?rd={}", encode(ROUTER));
    let at = b.see(&page).await.to;
    assert_eq!(at, format!("/mailed?rd={}", encode(&page)));
    b.send(&at, "/mailed", &[("rd", &page)]).await;
    let letter = p.letters().await.pop().unwrap();
    let digits = |w: &&str| w.len() == 8 && w.bytes().all(|c| c.is_ascii_digit());
    let code = letter.text.split_whitespace().find(digits).unwrap().to_string();
    let g = b.send(&at, "/mailed", &[("rd", &page), ("code", &code)]).await;
    assert_eq!(g.to, page);
    assert!(b.see(&page).await.body.contains(ROUTER));
}

/// Without mail there is no way to confirm a new address: the password alone must not take the confirmed one away.
#[tokio::test]
async fn an_address_where_no_mail_is_sent() {
    let p = porter_with(crate::config::Config {
        mail: None,
        ..example()
    })
    .await;
    p.sql("UPDATE people SET email_ok = 1").await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    assert_eq!(b.see("/email").await.status, 403);
    assert_eq!(
        b.send("/me", "/email", &[("email", "thief@example.org")]).await.status,
        403
    );
    let mut home = p.browser(HOME);
    home.sign_in("ana", "right password", "").await;
    assert_eq!(home.see("/email").await.status, 200);
}
