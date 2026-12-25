// SPDX-License-Identifier: AGPL-3.0-or-later
//! Groups that include others: what opens, what apps hear, and what the owner's pages offer.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use super::*;

const MUSIC: &str = "https://photos.example.org/";

/// ana has "user" from the configuration, and with it the lowest level of the music app and the films.
fn levels() -> crate::config::Config {
    let mut cfg = example();
    let all = json!([
        {"group": "music-guest", "app": "Music (Player)", "name": "as a guest"},
        {"group": "music", "app": "Music (Player)", "name": "library", "about": "Songs of their own."},
        {"group": "music-admin", "app": "Music (Player)", "name": "administrator"},
        {"group": "films", "app": "Jellyfin", "name": "films"},
        {"group": "series", "app": "Jellyfin", "name": "series"},
        {"group": "books", "name": "Books"},
        {"group": "friends", "name": "Everything for friends"},
    ]);
    cfg.gives = serde_json::from_value(all).unwrap();
    let includes = json!({"user": ["music-guest", "films"], "music": ["music-guest"], "music-admin": ["music"],
        "friends": ["music", "films", "books"]});
    cfg.includes = serde_json::from_value(includes).unwrap();
    let rule =
        |domain, group: &str, policy| json!({"domain": domain, "policy": policy, "subject": format!("group:{group}")});
    cfg.rules = json!({"default_policy": "deny", "rules": [
        rule("photos.example.org", "music-guest", "one_factor"),
        rule("router.example.org", "books", "two_factor"),
    ]});
    let key = concat!(env!("CARGO_MANIFEST_DIR"), "/../oidc/tests/only-for-tests.pem");
    let opens: Vec<_> = ["music-admin", "music", "music-guest"]
        .map(|g| json!({"group": g, "both": true}))
        .into();
    let openid = json!({"key_file": key, "clients": [{"id": "music", "name": "Music", "auth": "none", "pkce": true,
        "redirects": [BACK], "scopes": ["openid", "profile", "groups", "offline_access"], "id_claims": ["groups"], "opens": opens}]});
    cfg.openid = Some(serde_json::from_value(openid).unwrap());
    cfg.check().unwrap();
    cfg
}

async fn with_levels() -> Porter {
    porter_with(levels()).await
}

impl Porter {
    async fn tick(&self, all: &[&str]) {
        let all: Vec<String> = all.iter().map(|g| (*g).to_string()).collect();
        let work = move |t: &store::Transaction| {
            t.execute("DELETE FROM groups WHERE person = 'a1' AND NOT listed", [])?;
            for g in &all {
                let (name, eased) = (g.trim_end_matches('*'), g.ends_with('*'));
                let q = "INSERT INTO groups (person, name, one_ok) VALUES ('a1', ?1, ?2)";
                t.execute(q, params![name, eased])?;
            }
            Ok(())
        };
        self.app.store.change(work).await.unwrap();
    }

    async fn ticked(&self, who: &'static str) -> Vec<String> {
        let work = move |t: &store::Transaction| {
            let mut q = t.prepare(
                "SELECT name || iif(one_ok, '*', '') FROM groups WHERE person = ?1 AND NOT listed ORDER BY name",
            )?;
            let all = q.query_map([who], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
            Ok(all)
        };
        self.app.store.change(work).await.unwrap()
    }
}

fn sorted(v: &Value) -> Vec<&str> {
    let mut all: Vec<_> = v.as_array().unwrap().iter().map(|g| g.as_str().unwrap()).collect();
    all.sort_unstable();
    all
}

#[tokio::test]
async fn an_app_hears_the_highest_level_only() {
    let p = with_levels().await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    p.sql("UPDATE sessions SET second_at = first_at").await;
    for (ticks, told) in [
        (&["music"][..], &["films", "music", "user"][..]),
        (&["music-admin"], &["films", "music-admin", "user"]),
        (&[], &["films", "music-guest", "user"]),
    ] {
        p.tick(ticks).await;
        let page = b.see(&wish("music", "").replace("offline_access", "groups")).await.to;
        let back = b.see(&page).await.to;
        let (status, tokens) = p.redeem("music", &back).await;
        assert_eq!(status, 200);
        let id = tokens["id_token"].as_str().unwrap().split('.').nth(1).unwrap();
        let id: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(id).unwrap()).unwrap();
        assert_eq!(sorted(&id["groups"]), told);
        let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
        let r = Request::get("/api/oidc/userinfo").header("authorization", bearer);
        let info: Value = serde_json::from_str(&p.send(r, String::new()).await.body).unwrap();
        assert_eq!(sorted(&info["groups"]), told);
        let site = format!("{SITE}={}", b.jar[SITE]);
        let header = sign_in::told(&p, site, MUSIC, "remote-groups").await.unwrap();
        assert_eq!(header.split(',').collect::<Vec<_>>(), told);
    }
}

#[tokio::test]
async fn included_groups_open_and_ease_nothing() {
    let p = with_levels().await;
    let mut b = p.browser(AWAY);
    b.sign_in("ana", "right password", "").await;
    // The rule names only the guests.
    assert_eq!(b.open(MUSIC).await.status, 200);
    assert_eq!(b.open(ROUTER).await.status, 403);
    // Her "user" opens the app too, and asks for both: what is said of "library" does not change that.
    p.tick(&["music*"]).await;
    let ask = b.app("music", "").await;
    assert!(b.see(&ask).await.to.is_empty());
    // Books come with "friends", for which a password is enough; the rule is about books.
    p.tick(&["friends*"]).await;
    assert_ne!(b.open(ROUTER).await.status, 200);
    p.tick(&["books*"]).await;
    assert_eq!(b.open(ROUTER).await.status, 200);
    // With nothing else that opens the app, it is enough.
    p.sql("DELETE FROM groups WHERE person = 'a1'").await;
    p.tick(&["music*"]).await;
    let ask = b.app("music", "").await;
    assert!(b.see(&ask).await.to.starts_with(BACK));
}

#[tokio::test]
async fn the_page_shows_groups_and_what_is_in_them() {
    let p = with_levels().await;
    let mut o = owner(&p).await;
    let ana = "/people/one?id=a1";
    let page = o.see(ana).await.body;
    for (there, what) in [
        // From the configuration, with what is in it; that is offered nowhere else.
        (
            true,
            "<strong>user</strong><small class=\"holds\">In it: films, music-guest</small>",
        ),
        (false, "gives:user"),
        (false, "gives:films"),
        (false, "gives:music-guest"),
        (true, "gives:music\""),
        (true, "<strong>music</strong><small>Music (Player): library</small>"),
        // Of what is in what is in it, nothing.
        (true, "In it: books, films, music</small>"),
        (true, "gives:series"),
        // The app's own text is not shown, and nothing about a password where nothing asks for more.
        (false, "Songs of their own"),
        (false, "one:series"),
        (true, "one:music\""),
    ] {
        assert_eq!(page.contains(what), there, "{what}: {page}");
    }
    // A smaller tick, then one that covers it: hidden, kept, and there again when the larger one goes.
    let save = [("id", "a1"), ("gives:books", "1"), ("gives:music", "1")];
    o.send(ana, "/people/opens", &save).await;
    assert_eq!(p.ticked("a1").await, ["books", "music"]);
    let hidden = "data-group=\"books\" data-has=\"\" hidden";
    assert!(!o.see(ana).await.body.contains(hidden));
    let save = [("id", "a1"), ("gives:books", "1"), ("gives:friends", "1")];
    o.send(ana, "/people/opens", &save).await;
    assert!(o.see(ana).await.body.contains(hidden));
    assert_eq!(p.ticked("a1").await, ["books", "friends"]);
    // An invite, for somebody who has nothing yet.
    let form = [
        ("name", "Eva"),
        ("days", "7"),
        ("gives:music", "1"),
        ("gives:films", "1"),
        ("one:music", "1"),
        ("one:films", "1"),
    ];
    let made = o.send("/people/invite", "/people/invite", &form).await.body;
    let link = link_in(&made, "join");
    let list = o.see("/people").await.body;
    assert!(
        list.contains("Only a password for: music."),
        "nothing asks more for films"
    );
    let (code, pw) = (link.split('=').nth(1).unwrap(), "a long password");
    let form = [("code", code), ("name", "eva"), ("password", pw), ("again", pw)];
    p.browser(AWAY).send(&link, "/join", &form).await;
    p.sql("UPDATE groups SET person = 'c3' WHERE person = (SELECT id FROM people WHERE name = 'eva')")
        .await;
    assert_eq!(p.ticked("c3").await, ["films", "music*"]);
}

/// The list names the groups somebody was given, and not what is in those.
#[tokio::test]
async fn the_list_counts_nothing_twice() {
    let p = with_levels().await;
    let mut o = owner(&p).await;
    for (ticks, said) in [
        (
            &["music-guest", "music", "music-admin", "films", "gone-since"][..],
            "<b>music-admin</b> <b>user</b> ",
        ),
        (
            &["friends", "music", "series"],
            "<b>friends</b> <b>series</b> <b>user</b> ",
        ),
        (&[], "<b>user</b> "),
    ] {
        p.tick(ticks).await;
        let list = o.see("/people").await.body;
        let ana = list.split("<strong>ana</strong>").nth(1).unwrap();
        let names = ana.split("<span class=\"names\">").nth(1).unwrap();
        assert_eq!(names.split("</span>").next().unwrap(), said);
    }
}

/// Being in a group that includes the owner's does not make an owner.
#[tokio::test]
async fn nobody_becomes_the_owner_by_inclusion() {
    let mut cfg = example();
    cfg.includes = serde_json::from_value(json!({"user": ["admin"]})).unwrap();
    cfg.check().unwrap();
    let p = porter_with(cfg).await;
    let mut b = p.browser(HOME);
    b.sign_in("ana", "right password", "").await;
    p.sql("UPDATE sessions SET second_at = first_at").await;
    assert_eq!(b.see("/people").await.status, 403);
}

/// "As a guest" starts with a password being enough; the owner may say otherwise, and that stays.
#[tokio::test]
async fn a_password_is_enough_from_the_start() {
    let mut cfg = levels();
    cfg.gives[0].password_enough = true;
    cfg.check().unwrap();
    let p = porter_with(cfg).await;
    let mut o = owner(&p).await;
    let on = "name=\"one:music-guest\" value=\"1\" checked";
    let (invite, bob) = ("/people/invite", "/people/one?id=b2");
    for page in [invite, bob] {
        let body = o.see(page).await.body;
        assert!(
            body.contains(on) && body.contains("name=\"one:music\" value=\"1\">"),
            "only the guest's"
        );
    }
    // As a browser without the script sends it: all the boxes, also the hidden ones.
    let guest = [("id", "b2"), ("gives:music-guest", "1"), ("one:music-guest", "1")];
    o.send(bob, "/people/opens", &guest).await;
    assert_eq!(p.ticked("b2").await, ["music-guest*"]);
    let mut b = p.browser(AWAY);
    b.sign_in("bob", "right password", "").await;
    let ask = b.app("music", "").await;
    assert!(b.see(&ask).await.to.starts_with(BACK), "a password only");
    // Unticked: kept, also when the page is saved again as it opens.
    o.send(bob, "/people/opens", &guest[..2]).await;
    assert!(!o.see(bob).await.body.contains(on));
    assert_eq!(p.ticked("b2").await, ["music-guest"]);
    let ask = b.app("music", "").await;
    assert!(b.see(&ask).await.to.is_empty(), "both again");
    // Not ticked, it counts for nothing, and never for a higher level.
    o.send(bob, "/people/opens", &[("id", "b2"), ("one:music-guest", "1")])
        .await;
    assert!(p.ticked("b2").await.is_empty());
    let higher = [("id", "b2"), ("gives:music", "1"), ("one:music-guest", "1")];
    o.send(bob, "/people/opens", &higher).await;
    assert_eq!(p.ticked("b2").await, ["music"]);
    // Through an invite.
    let form = [
        ("name", "Eva"),
        ("days", "7"),
        ("gives:music-guest", "1"),
        ("one:music-guest", "1"),
    ];
    let made = o.send(invite, invite, &form).await.body;
    let link = link_in(&made, "join");
    let (code, pw) = (link.split('=').nth(1).unwrap(), "a long password");
    let form = [("code", code), ("name", "eva"), ("password", pw), ("again", pw)];
    let mut eva = p.browser(AWAY);
    eva.send(&link, "/join", &form).await;
    eva.sign_in("eva", pw, "").await;
    let ask = eva.app("music", "").await;
    assert!(eva.see(&ask).await.to.starts_with(BACK));
    // ana has it through "user".
    let mut ana = p.browser(AWAY);
    ana.sign_in("ana", "right password", "").await;
    let ask = ana.app("music", "").await;
    assert!(ana.see(&ask).await.to.is_empty());
}
