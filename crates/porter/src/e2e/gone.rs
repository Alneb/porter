// SPDX-License-Identifier: AGPL-3.0-or-later
//! Removed people, and what their apps are told.

use serde_json::{Value, json};

use super::*;

const GATE: &str = "gate-gate-gate-gate-gate-gate-gate";
const MUSIC: &str = "music-music-music-music-music-music";
const REST: &str = "rest-rest-rest-rest-rest-rest-rest";

/// ana and bob came with an invite. The gate has said that its app is Films.
async fn with_helpers() -> Porter {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("porter-gone-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, key: &str| {
        std::fs::write(dir.join(name), key).unwrap();
        dir.join(name)
    };
    let mut cfg = example();
    let inside = json!({"listen": "127.0.0.1:1", "key_file": file("gate", GATE), "groups": ["films"]});
    cfg.inside = Some(serde_json::from_value(inside).unwrap());
    let helpers = json!([{"key_file": file("music", MUSIC), "apps": ["Music", "Radio"]}, {"key_file": file("rest", REST), "apps": ["Photos"]}]);
    cfg.helpers = serde_json::from_value(helpers).unwrap();
    cfg.includes = serde_json::from_value(
        json!({"user": ["films", "music", "radio", "photos-admin"], "photos-admin": ["photos"]}),
    )
    .unwrap();
    let gives = json!([{"group": "films", "app": "Films", "name": "old"}, {"group": "music", "app": "Music", "name": "library"},
        {"group": "radio", "name": "Radio"}, {"group": "photos", "app": "Photos", "name": "view"},
        {"group": "photos-admin", "app": "Photos", "name": "administrator"}]);
    cfg.gives = serde_json::from_value(gives).unwrap();
    cfg.check().unwrap();
    let p = porter_with(cfg).await;
    std::fs::remove_dir_all(&dir).unwrap();
    p.sql("UPDATE people SET invite = 'i' WHERE id IN ('a1', 'b2'); UPDATE people SET known_as = 'Old Ana' WHERE id = 'a1'").await;
    p.app.accounts.lock().unwrap().app = "Films".into();
    p
}

impl Porter {
    async fn helper(&self, method: &str, key: &str, body: Value) -> (u16, Value) {
        let inside = crate::inside::router(self.app.clone(), GATE.into(), vec!["films".into()]);
        let r = Request::builder()
            .method(method)
            .uri("/inside/gone")
            .header("x-porter-key", key);
        let r = inside
            .oneshot(r.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = r.status().as_u16();
        let body = to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// Who is open for this helper, and in which apps.
    async fn open_for(&self, key: &str) -> Vec<String> {
        let (status, all) = self.helper("GET", key, Value::Null).await;
        assert_eq!(status, 200);
        let one = |g: &Value| {
            format!(
                "{} {} {}",
                g["name"].as_str().unwrap(),
                g["how"].as_str().unwrap(),
                g["apps"]
            )
        };
        all.as_array().unwrap().iter().map(one).collect()
    }
}

fn done(app: &str, how: &str) -> Value {
    json!({"app": app, "name": "ana", "how": how, "done": true})
}

#[tokio::test]
async fn archived_then_deleted() {
    let p = with_helpers().await;
    let mut o = owner(&p).await;
    let sure = "/people/remove?id=a1";
    let page = o.see(sure).await.body;
    assert!(page.contains("value=\"archive\" checked") && page.contains("Old Ana"));
    assert!(page.contains("Music, Radio, Photos, Films"));
    for name in ["", "bob"] {
        let r = o
            .send(
                sure,
                "/people/remove",
                &[("id", "a1"), ("how", "delete"), ("name", name)],
            )
            .await;
        assert!(r.body.contains("Nothing was changed"), "{name}");
    }
    assert!(p.open_for(GATE).await.is_empty());
    assert_eq!(
        o.send(sure, "/people/remove", &[("id", "a1"), ("how", "archive")])
            .await
            .to,
        "/people"
    );

    let (_, all) = p.helper("GET", GATE, Value::Null).await;
    let at = all[0]["at"].clone();
    assert_eq!(
        all,
        json!([{"id": "a1", "name": "ana", "known_as": "Old Ana", "groups": ["films", "music", "photos", "photos-admin", "radio", "user"], "how": "archive",
        "at": at, "apps": ["Films"]}])
    );
    assert_eq!(p.open_for(MUSIC).await, ["ana archive [\"Music\",\"Radio\"]"]);
    // Only for its own apps, and with a key.
    assert_eq!(p.helper("GET", "wrong", Value::Null).await.0, 403);
    for (key, app) in [
        (MUSIC, "Photos"),
        (MUSIC, "Films"),
        (GATE, "Music"),
        ("wrong", "Music"),
        (REST, "Other"),
    ] {
        assert_eq!(p.helper("POST", key, done(app, "archive")).await.0, 403, "{app}");
    }
    let mut failed = done("Radio", "archive");
    failed["done"] = false.into();
    failed["error"] = "no <b>answer</b>".into();
    assert_eq!(p.helper("POST", MUSIC, failed.clone()).await, (200, json!(true)));
    assert_eq!(
        p.helper("POST", MUSIC, done("Music", "archive")).await,
        (200, json!(true))
    );
    assert_eq!(p.open_for(MUSIC).await, ["ana archive [\"Radio\"]"]);
    let list = o.see("/people").await.body;
    assert!(list.contains("Music: locked") && list.contains("no &lt;b&gt;answer") && list.contains("Films: waiting"));
    p.helper("POST", MUSIC, done("Radio", "archive")).await;
    p.helper("POST", MUSIC, failed).await;
    assert!(p.open_for(MUSIC).await.is_empty(), "done stays done");
    assert_eq!(
        p.helper("POST", MUSIC, done("Music", "delete")).await,
        (200, json!(false)),
        "nobody asked for that"
    );

    // Later: gone for good, and every app has it to do again.
    let more = "/people/gone?id=a1";
    let r = o.send(more, "/people/gone", &[("id", "a1"), ("name", "an")]).await;
    assert!(r.body.contains("Nothing was changed"));
    assert_eq!(
        o.send(more, "/people/gone", &[("id", "a1"), ("name", "ana")]).await.to,
        "/people"
    );
    assert_eq!(p.open_for(MUSIC).await, ["ana delete [\"Music\",\"Radio\"]"]);
    assert_eq!(
        p.helper("POST", MUSIC, done("Music", "archive")).await,
        (200, json!(false)),
        "too late"
    );
    let mut said = done("Music", "delete");
    said["note"] = "x".repeat(300).into();
    p.helper("POST", MUSIC, said).await;
    assert_eq!(p.open_for(MUSIC).await, ["ana delete [\"Radio\"]"]);
    let list = o.see("/people").await.body;
    assert!(list.contains(&format!("Music: done: {}", "x".repeat(200))));
    assert_eq!(o.see(more).await.to, "/people", "nothing more to delete");
}

/// A helper may go by the name, and an account of that name in an app they never had is somebody else's.
#[tokio::test]
async fn only_the_apps_they_had() {
    let p = with_helpers().await;
    let mut o = owner(&p).await;
    let remove = [("id", "b2"), ("how", "delete"), ("name", "bob")];
    let report = |app: &str| json!({"app": app, "name": "bob", "how": "delete", "done": true});
    // Had the music, and not any more; then came the highest level of the photos, which brings the lower one.
    for gives in [
        &[("id", "b2"), ("gives:music", "1")][..],
        &[
            ("id", "b2"),
            ("gives:photos-admin", "1"),
            ("level:photos", "photos-admin"),
        ],
    ] {
        o.send("/people/one?id=b2", "/people/opens", gives).await;
    }
    let sure = o.see("/people/remove?id=b2").await.body;
    assert!(sure.contains("Done by itself in: Music, Photos."), "{sure}");
    o.send("/people/remove?id=b2", "/people/remove", &remove).await;
    assert_eq!(p.open_for(MUSIC).await, ["bob delete [\"Music\"]"]);
    assert_eq!(p.open_for(REST).await, ["bob delete [\"Photos\"]"]);
    assert!(p.open_for(GATE).await.is_empty());
    let list = o.see("/people").await.body;
    assert!(list.contains("Music: waiting") && list.contains("Photos: waiting"));
    assert!(!list.contains("Radio") && !list.contains("Films: waiting"), "{list}");
    assert_eq!(p.helper("POST", MUSIC, report("Radio")).await, (200, json!(false)));
    assert_eq!(p.helper("POST", MUSIC, report("Music")).await, (200, json!(true)));
    assert!(p.open_for(MUSIC).await.is_empty());
}

#[tokio::test]
async fn who_had_no_app_is_done_at_once() {
    let p = with_helpers().await;
    let mut o = owner(&p).await;
    o.send(
        "/people/remove?id=b2",
        "/people/remove",
        &[("id", "b2"), ("how", "archive")],
    )
    .await;
    for key in [GATE, MUSIC, REST] {
        assert!(p.open_for(key).await.is_empty());
    }
    let list = o.see("/people").await.body;
    assert!(list.contains("<strong>bob</strong>") && !list.contains("/people/gone?id=b2"));
    assert_eq!(o.see("/people/gone?id=b2").await.to, "/people");
}

/// What a group brings later counts too, and what it brought before.
#[tokio::test]
async fn what_a_group_included_is_remembered() {
    let p = with_helpers().await;
    let work = |t: &store::Transaction| {
        t.execute_batch("DELETE FROM includes; INSERT INTO includes (name, has) VALUES ('other', 'radio')")?;
        store::groups::hold(t)?;
        t.execute_batch("DELETE FROM includes; INSERT INTO includes (name, has) VALUES ('other', 'photos')")?;
        store::groups::hold(t)?;
        Ok(())
    };
    p.app.store.change(work).await.unwrap();
    let mut o = owner(&p).await;
    o.send(
        "/people/remove?id=b2",
        "/people/remove",
        &[("id", "b2"), ("how", "archive")],
    )
    .await;
    assert_eq!(p.open_for(MUSIC).await, ["bob archive [\"Radio\"]"]);
    assert_eq!(p.open_for(REST).await, ["bob archive [\"Photos\"]"]);
}

#[tokio::test]
async fn who_was_in_no_app_is_nobodys_work() {
    let p = with_helpers().await;
    let mut o = owner(&p).await;
    // Refused while waiting.
    p.sql("UPDATE people SET state = 'waiting' WHERE id = 'b2'").await;
    o.send("/people", "/people/remove", &[("id", "b2")]).await;
    assert!(p.open_for(REST).await.is_empty());
    // By themselves: never more than locked.
    let mut b = p.browser(HOME);
    b.sign_in("ana", "right password", "").await;
    p.sql("UPDATE sessions SET second_at = first_at").await;
    b.send("/leave", "/leave", &[("how", "delete"), ("name", "ana")]).await;
    assert_eq!(p.open_for(REST).await, ["ana archive [\"Photos\"]"]);
    // An app that another helper answers for is not the gate's.
    p.app.accounts.lock().unwrap().app = "Photos".into();
    assert!(p.open_for(GATE).await.is_empty());
}
