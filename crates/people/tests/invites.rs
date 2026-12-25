// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(clippy::unwrap_used)]

use people::invite::{self, New};
use people::{By, No, State, confirm_email, for_reset, get, let_in, reset};
use signin::link::{Purpose, make};
use store::{Store, Transaction};

const OWNER: By = By {
    id: "owner",
    place: "home",
};

fn new<'a>(email: Option<&'a str>, places: u32, groups: &'a [String]) -> New<'a> {
    New {
        eased: &[],
        known_as: None,
        label: "films",
        email,
        groups,
        places,
        ask: false,
        person_until: None,
        until: 100,
    }
}

fn films() -> Vec<String> {
    vec!["films".into()]
}

fn why<T: std::fmt::Debug>(r: anyhow::Result<T>) -> No {
    *r.unwrap_err().downcast_ref::<No>().unwrap()
}

/// As `Store::change`: a refusal leaves nothing behind.
fn try_it<T>(t: &Transaction, f: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    t.execute_batch("SAVEPOINT x")?;
    let r = f();
    t.execute_batch(if r.is_ok() {
        "RELEASE x"
    } else {
        "ROLLBACK TO x; RELEASE x"
    })?;
    r
}

async fn with(f: impl FnOnce(&Transaction) -> anyhow::Result<()> + Send + 'static) {
    let work = |t: &Transaction| {
        t.execute("INSERT INTO gives (name) VALUES ('films')", [])?;
        f(t)
    };
    Store::memory().unwrap().change(work).await.unwrap();
}

fn form<'a>(name: &'a str, email: Option<&'a str>) -> invite::Form<'a> {
    invite::Form {
        name,
        email,
        password_hash: "h",
    }
}

#[tokio::test]
async fn sent_by_mail_the_address_is_theirs() {
    with(|t| {
        let g = films();
        let c = invite::make(t, OWNER, &new(Some("pau@example.net"), 9, &g), &g, 0)?;
        assert_eq!(
            invite::look(t, c.expose(), 1)?.unwrap().places,
            1,
            "one address, one person"
        );
        let typed = Some("thief@example.net");
        let came = invite::accept(t, c.expose(), form("pau", typed), "", 1)?;
        assert_eq!(came.confirm.as_deref(), Some("pau@example.net"), "never the typed one");
        let p = get(t, &came.id)?.unwrap();
        assert_eq!((p.email.as_deref(), p.email_ok), (Some("pau@example.net"), false));
        assert_eq!(p.state, State::Active);
        assert!(p.groups.is_given("films") && p.groups.eased().is_empty());
        assert!(for_reset(t, "PAU@example.net")?.is_none(), "it may have been passed on");
        let mail = make(t, Purpose::ConfirmEmail, &came.id, "pau@example.net", 50)?;
        confirm_email(t, mail.expose(), "", 2)?;
        assert!(for_reset(t, "PAU@example.net")?.is_some());
        assert!(invite::look(t, c.expose(), 1)?.is_none(), "used up");
        let again = try_it(t, || invite::accept(t, c.expose(), form("eva", None), "", 1));
        assert_eq!(why(again), No::Link);
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn by_link_the_address_is_optional_and_not_yet_theirs() {
    with(|t| {
        let g = films();
        let c = invite::make(t, OWNER, &new(None, 3, &g), &g, 0)?;
        let c = c.expose();
        let none = invite::accept(t, c, form("eva", Some("  ")), "", 1)?;
        assert_eq!((get(t, &none.id)?.unwrap().email, none.confirm), (None, None));

        let came = invite::accept(t, c, form("pau", Some("pau@example.net")), "", 1)?;
        assert_eq!(came.confirm.as_deref(), Some("pau@example.net"));
        assert!(
            for_reset(t, "pau")?.is_none(),
            "no reset to an address nobody answered from"
        );
        let mail = make(t, Purpose::ConfirmEmail, &came.id, "pau@example.net", 50)?;
        assert_eq!(why(try_it(t, || reset(t, mail.expose(), "h", "", 2))), No::Link);
        confirm_email(t, mail.expose(), "", 2)?;
        assert_eq!(for_reset(t, "pau")?.unwrap().1, ["pau@example.net"]);

        // The same address by somebody else: never confirmed twice.
        let thief = invite::accept(t, c, form("zoe", Some("pau@example.net")), "", 3)?;
        let mail = make(t, Purpose::ConfirmEmail, &thief.id, "pau@example.net", 50)?;
        assert_eq!(why(try_it(t, || confirm_email(t, mail.expose(), "", 4))), No::Link);
        assert_eq!(for_reset(t, "pau@example.net")?.unwrap().0, came.id);
        assert!(invite::look(t, c, 4)?.is_none(), "all three places are taken");
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn a_refusal_costs_no_place() {
    with(|t| {
        let g = films();
        let c = invite::make(t, OWNER, &new(None, 1, &g), &g, 0)?;
        let c = c.expose();
        t.execute(
            "INSERT INTO people (id, name, state, created) VALUES ('1','eva','removed',0)",
            [],
        )?;
        let go = |name, mail| try_it(t, || invite::accept(t, c, form(name, mail), "", 1));
        assert_eq!(why(go("eva", None)), No::NameTaken);
        assert_eq!(why(go("EVA", None)), No::BadName);
        assert_eq!(why(go("pau", Some("nonsense"))), No::BadEmail);
        assert_eq!(invite::look(t, c, 1)?.unwrap().places, 1);
        assert!(invite::look(t, c, 100)?.is_none(), "too late");
        assert!(go("pau", None).is_ok());
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn waiting_closing_and_new_links() {
    with(|t| {
        let g = films();
        let mut ask = new(None, 5, &g);
        ask.ask = true;
        let old = invite::make(t, OWNER, &ask, &g, 0)?;
        let id = invite::look(t, old.expose(), 1)?.unwrap().id;
        let c = invite::new_link(t, OWNER, &id, 1)?;
        assert!(invite::look(t, old.expose(), 1)?.is_none());
        let came = invite::accept(t, c.expose(), form("pau", None), "", 1)?;
        assert!(came.waits && get(t, &came.id)?.unwrap().state == State::Waiting);
        let_in(t, OWNER, &came.id, 2)?;
        assert_eq!(why(let_in(t, OWNER, &came.id, 2)), No::Person);
        assert_eq!(invite::open(t, 2)?.len(), 1);
        invite::close(t, OWNER, &id, 2)?;
        assert!(invite::look(t, c.expose(), 2)?.is_none() && invite::open(t, 2)?.is_empty());

        let wants_admin = vec!["admin".into()];
        assert!(invite::make(t, OWNER, &new(None, 1, &wants_admin), &g, 0).is_err());
        Ok(())
    })
    .await;
}
