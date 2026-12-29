// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signing in to apps (OpenID Connect): the part of it that ours use (docs/SECURITY.md, 23 to 26).
//!
//! A *grant* is one sign-in of one person to one app. Its code, access tokens and refresh tokens hang
//! on it, so ending the grant ends them all. Whether the person may is asked again at every renewal.

mod key;
mod request;

use std::collections::HashMap;

use anyhow::Result;
pub use key::{Key, claims};
use people::Person;
pub use request::{Bad, Prompt, Request, once, verifier_fits};
use serde::Deserialize;
use serde_json::{Value, json};
use store::groups::Groups;
use store::{Kind, OptionalExtension, Secret, Transaction, note, params};
use subtle::ConstantTimeEq;

const CODE: i64 = 60;
const HOUR: i64 = 3600;
/// A refresh token not used for this long ends, and a grant ends after this long whatever is done.
const UNUSED: i64 = 30 * store::DAY;
const WHOLE: i64 = 180 * store::DAY;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Auth {
    Basic,
    Post,
    /// Runs in the browser and can keep no secret: PKCE instead.
    None,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opens {
    pub group: String,
    /// Both factors.
    pub both: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub id: String,
    pub name: String,
    pub auth: Auth,
    /// Holds the SHA-256 of the secret, as hex. The secret itself is long and random.
    pub secret_hash_file: Option<std::path::PathBuf>,
    #[serde(skip)]
    pub secret_hash: Option<[u8; 32]>,
    pub redirects: Vec<String>,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub pkce: bool,
    /// The first that fits a person counts. None: they may not.
    pub opens: Vec<Opens>,
    /// Claims this app wants in the ID token already.
    #[serde(default)]
    pub id_claims: Vec<String>,
    /// For whom its access tokens are. Not empty: they are signed texts others can check (mail).
    #[serde(default)]
    pub audience: Vec<String>,
    /// Where the app wants to hear that somebody was signed out everywhere: `http://` on an internal network.
    pub logout: Option<String>,
    /// Its address sends people on to an app on their device (Vaultwarden, to `bitwarden://`). Browsers block that at the
    /// end of a form, so they leave from a page of ours, as for an address that is an app's own.
    #[serde(default)]
    pub hands_on: bool,
    /// Both factors from everybody, whatever `opens` or the owner say. Porter's configuration says so in one place
    /// for the app and its sites.
    #[serde(skip)]
    pub always_both: bool,
}

impl Client {
    /// `Some(true)`: with both factors.
    pub fn may(&self, groups: &Groups) -> Option<bool> {
        let opens: Vec<_> = self.opens.iter().map(|o| (&o.group[..], o.both)).collect();
        groups.may(&opens).map(|both| both || self.always_both)
    }

    pub fn check(&self) -> Result<()> {
        // `https`, or an app's own, as `app.photos:///back`. Never what a browser would run or send in the clear.
        let never = ["http", "javascript", "data", "file", "blob", "about", "vbscript"];
        let fine =
            |u: &String| url::Url::parse(u).is_ok_and(|u| !never.contains(&u.scheme()) && u.fragment().is_none());
        let secret = (self.auth == Auth::None) != self.secret_hash.is_some();
        let public = self.auth != Auth::None || self.pkce;
        if self.id.is_empty() || !secret || !public || self.redirects.is_empty() || !self.redirects.iter().all(fine) {
            anyhow::bail!("the app {:?} is not described rightly", self.id);
        }
        Ok(())
    }

    fn proves(&self, secret: &str) -> bool {
        self.secret_hash
            .is_some_and(|h| bool::from(h.ct_eq(&store::hash(secret))))
    }
}

/// Which app sends this? With the way of sending it registered for it, and no other.
pub fn who<'a>(
    clients: &'a [Client],
    basic: Option<(&str, &str)>,
    form: &HashMap<String, String>,
) -> Option<&'a Client> {
    let (id, posted) = (form.get("client_id"), form.get("client_secret"));
    let name = basic.map(|b| b.0).or(id.map(String::as_str))?;
    if id.is_some_and(|i| i != name) {
        return None;
    }
    let c = clients.iter().find(|c| c.id == name)?;
    let good = match (c.auth, basic, posted) {
        (Auth::Basic, Some((_, s)), None) => c.proves(s),
        (Auth::Post, None, Some(s)) => c.proves(s),
        (Auth::None, None, None) => true,
        _ => false,
    };
    good.then_some(c)
}

/// The person was just seen to have the session this is for, with these proofs.
pub struct Proved {
    pub at: i64,
    pub both: bool,
}

/// A code for the app: one minute, one use.
pub fn grant(t: &Transaction, r: &Request, person: &str, p: &Proved, place: &str, now: i64) -> Result<Secret> {
    let (id, code) = (store::new_id()?, Secret::new()?);
    t.execute(
        "INSERT INTO grants (id, client, person, scopes, nonce, proved, both, created, until) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![id, r.client, person, r.scopes.join(" "), r.nonce, p.at, p.both, now, now + WHOLE],
    )?;
    t.execute(
        "INSERT INTO grant_codes (hash, grant_id, redirect, challenge, until) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![code.hash(), id, r.redirect, r.challenge, now + CODE],
    )?;
    note(t, now, person, Kind::Apps, &format!("signed in to {}", r.client), place)?;
    Ok(code)
}

struct Grant {
    id: String,
    client: String,
    person: String,
    scopes: String,
    nonce: String,
    proved: i64,
    both: bool,
    until: i64,
}

fn find(t: &Transaction, id: &str, now: i64) -> Result<Option<Grant>> {
    let q = "SELECT id, client, person, scopes, nonce, proved, both, until FROM grants WHERE id = ?1 AND until > ?2";
    let read = |r: &store::sqlite::Row| {
        Ok(Grant {
            id: r.get(0)?,
            client: r.get(1)?,
            person: r.get(2)?,
            scopes: r.get(3)?,
            nonce: r.get(4)?,
            proved: r.get(5)?,
            both: r.get(6)?,
            until: r.get(7)?,
        })
    };
    Ok(t.query_row(q, params![id, now], read).optional()?)
}

pub fn end(t: &Transaction, grant: &str) -> Result<()> {
    t.execute("DELETE FROM grants WHERE id = ?1", [grant])?;
    Ok(())
}

/// The person, if they may still use this app, as they are now.
fn still(t: &Transaction, c: &Client, g: &Grant, now: i64) -> Result<Option<Person>> {
    let p = people::get(t, &g.person)?;
    let p = p.filter(|p| p.active(now));
    Ok(p.filter(|p| c.may(&p.groups).is_some_and(|both| g.both || !both)))
}

/// `Err`: the word the app gets. It never says which part was wrong.
pub type Answered = std::result::Result<Value, &'static str>;
const NO: Answered = Err("invalid_grant");

pub struct Issuer<'a> {
    pub key: &'a Key,
    pub url: &'a str,
}

/// An app hands in what it has and gets tokens. Everything ends or changes in the one transaction, and
/// a refusal is an `Ok` for the database: what it ends must stay ended.
pub fn token(t: &Transaction, i: &Issuer, c: &Client, form: &HashMap<String, String>, now: i64) -> Result<Answered> {
    let get = |k: &str| form.get(k).map_or("", String::as_str);
    match get("grant_type") {
        "authorization_code" => first(t, i, c, get("code"), get("redirect_uri"), get("code_verifier"), now),
        "refresh_token" => again(t, i, c, get("refresh_token"), now),
        _ => Ok(Err("unsupported_grant_type")),
    }
}

fn first(
    t: &Transaction,
    i: &Issuer,
    c: &Client,
    code: &str,
    redirect: &str,
    verifier: &str,
    now: i64,
) -> Result<Answered> {
    let q = "SELECT c.grant_id, c.redirect, c.challenge, c.until, c.used, g.client FROM grant_codes c JOIN grants g ON g.id = c.grant_id WHERE c.hash = ?1";
    let read = |r: &store::sqlite::Row| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, bool>(4)?,
            r.get::<_, String>(5)?,
        ))
    };
    let Some((id, to, challenge, until, used, client)) = t.query_row(q, [store::hash(code)], read).optional()? else {
        return Ok(NO);
    };
    // Another app's code: not that app's to spoil.
    if client != c.id {
        return Ok(NO);
    }
    let good = !used && until > now && to == redirect && verifier_fits(&challenge, verifier);
    let g = find(t, &id, now)?.filter(|_| good);
    let Some(g) = g else {
        // Used twice, or tried with something wrong: somebody else has it.
        end(t, &id)?;
        return Ok(NO);
    };
    t.execute("UPDATE grant_codes SET used = 1 WHERE hash = ?1", [store::hash(code)])?;
    give(t, i, c, &g, &g.nonce, now)
}

/// How long a used refresh token may come again without ending the sign-in, in seconds.
const GRACE: i64 = 30;

fn again(t: &Transaction, i: &Issuer, c: &Client, refresh: &str, now: i64) -> Result<Answered> {
    let q = "SELECT k.grant_id, k.until, k.used_at, g.client FROM grant_tokens k JOIN grants g ON g.id = k.grant_id WHERE k.hash = ?1 AND k.kind = 'refresh'";
    let read = |r: &store::sqlite::Row| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, String>(3)?,
        ))
    };
    let Some((id, until, used, client)) = t.query_row(q, [store::hash(refresh)], read).optional()? else {
        return Ok(NO);
    };
    if client != c.id {
        return Ok(NO);
    }
    // Two tabs at once, or one more try after an answer was lost: refused, but no theft.
    if used.is_some_and(|at| (0..GRACE).contains(&(now - at))) {
        return Ok(NO);
    }
    let Some(g) = find(t, &id, now)?.filter(|_| used.is_none() && until > now) else {
        end(t, &id)?;
        return Ok(NO);
    };
    // Its access tokens are replaced too.
    t.execute(
        "DELETE FROM grant_tokens WHERE grant_id = ?1 AND kind = 'access'",
        [&id],
    )?;
    t.execute(
        "UPDATE grant_tokens SET used_at = ?2 WHERE hash = ?1",
        params![store::hash(refresh), now],
    )?;
    give(t, i, c, &g, "", now)
}

fn give(t: &Transaction, i: &Issuer, c: &Client, g: &Grant, nonce: &str, now: i64) -> Result<Answered> {
    let Some(p) = still(t, c, g, now)? else {
        end(t, &g.id)?;
        return Ok(NO);
    };
    // One that the app reads by itself is out of our hands until it ends.
    let lasts = if c.audience.is_empty() { HOUR } else { 5 * 60 };
    let until = (now + lasts).min(g.until);
    let access = if c.audience.is_empty() {
        Secret::new()?.expose().to_string()
    } else {
        let claims = json!({"iss": i.url, "sub": p.id, "aud": c.audience, "client_id": c.id, "scope": g.scopes, "iat": now, "nbf": now,
            "exp": until, "auth_time": g.proved, "jti": store::new_id()?});
        i.key.sign("at+jwt", &claims)?
    };
    let keep = "INSERT INTO grant_tokens (hash, grant_id, kind, until) VALUES (?1, ?2, ?3, ?4)";
    t.execute(keep, params![store::hash(&access), g.id, "access", until])?;

    let known = about(&p, &g.scopes);
    let mut id = json!({"iss": i.url, "sub": p.id, "aud": c.id, "azp": c.id, "iat": now, "exp": until, "auth_time": g.proved,
        "amr": if g.both { json!(["pwd", "mfa"]) } else { json!(["pwd"]) }, "at_hash": half(&access)});
    if !nonce.is_empty() {
        id["nonce"] = json!(nonce);
    }
    for k in &c.id_claims {
        if let Some(v) = known.get(k) {
            id[k] = v.clone();
        }
    }
    let mut out = json!({"access_token": access, "token_type": "bearer", "expires_in": until - now, "scope": g.scopes, "id_token": i.key.sign("JWT", &id)?});
    if g.scopes.split(' ').any(|s| s == "offline_access") {
        let refresh = Secret::new()?;
        t.execute(
            keep,
            params![refresh.hash(), g.id, "refresh", (now + UNUSED).min(g.until)],
        )?;
        out["refresh_token"] = json!(refresh.expose());
    }
    Ok(Ok(out))
}

fn half(access: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&store::hash(access)[..16])
}

const PROFILE: [&str; 11] = [
    "given_name",
    "middle_name",
    "family_name",
    "nickname",
    "gender",
    "birthdate",
    "locale",
    "zoneinfo",
    "website",
    "profile",
    "picture",
];

/// What the scopes say about a person.
fn about(p: &Person, scopes: &str) -> Value {
    let mut v = json!({"sub": p.id});
    for s in scopes.split(' ') {
        match s {
            "profile" => {
                v["preferred_username"] = json!(p.name);
                v["name"] = json!(p.shown());
                for k in PROFILE {
                    if let Some(x) = p.about.get(k) {
                        v[k] = json!(x);
                    }
                }
            }
            "email" => {
                if let Some(e) = p.sure_email() {
                    v["email"] = json!(e);
                    v["email_verified"] = json!(true);
                }
            }
            "phone" => {
                if let Some(n) = p.about.get("phone_number") {
                    v["phone_number"] = json!(n);
                    v["phone_number_verified"] = json!(false);
                }
            }
            "address" => {
                if let Some(a) = p.about.get("address") {
                    v["address"] = json!({"formatted": a});
                }
            }
            "groups" => v["groups"] = json!(p.groups.told_to_apps()),
            _ => {}
        }
    }
    v
}

/// For an app that asks with an access token.
pub fn userinfo(t: &Transaction, clients: &[Client], access: &str, now: i64) -> Result<Option<Value>> {
    let q = "SELECT grant_id FROM grant_tokens WHERE hash = ?1 AND kind = 'access' AND until > ?2";
    let id: Option<String> = t
        .query_row(q, params![store::hash(access), now], |r| r.get(0))
        .optional()?;
    let Some(g) = id.map(|id| find(t, &id, now)).transpose()?.flatten() else {
        return Ok(None);
    };
    let Some(c) = clients.iter().find(|c| c.id == g.client) else {
        return Ok(None);
    };
    Ok(still(t, c, &g, now)?.map(|p| about(&p, &g.scopes)))
}

/// Either token ends the whole sign-in. An unknown one is no error (RFC 7009).
pub fn revoke(t: &Transaction, c: &Client, token: &str) -> Result<()> {
    t.execute(
        "DELETE FROM grants WHERE client = ?2 AND id IN (SELECT grant_id FROM grant_tokens WHERE hash = ?1)",
        params![store::hash(token), c.id],
    )?;
    Ok(())
}

pub fn forget_old(t: &Transaction, now: i64) -> Result<()> {
    t.execute("DELETE FROM grant_tokens WHERE until <= ?1", [now])?;
    t.execute("DELETE FROM grants WHERE until <= ?1", [now])?;
    // Nothing left that could still be used.
    t.execute(
        "DELETE FROM grants WHERE created <= ?1 - 3600 AND id NOT IN (SELECT grant_id FROM grant_tokens)",
        [now],
    )?;
    Ok(())
}

pub fn discovery(url: &str) -> Value {
    json!({
        "issuer": url,
        "authorization_endpoint": format!("{url}/api/oidc/authorization"),
        "token_endpoint": format!("{url}/api/oidc/token"),
        "userinfo_endpoint": format!("{url}/api/oidc/userinfo"),
        "revocation_endpoint": format!("{url}/api/oidc/revocation"),
        "jwks_uri": format!("{url}/jwks.json"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email", "phone", "address", "groups", "offline_access"],
        "claims_supported": ["iss", "sub", "aud", "azp", "iat", "exp", "auth_time", "nonce", "amr", "at_hash", "preferred_username", "name", "email", "email_verified", "groups"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "prompt_values_supported": ["none", "login", "select_account"],
        "authorization_response_iss_parameter_supported": true,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use store::Store;

    const URL: &str = "https://auth.example.org";

    pub fn client() -> Client {
        let own = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        Client {
            id: "photos".into(),
            name: "Photos".into(),
            auth: Auth::Basic,
            secret_hash_file: None,
            secret_hash: Some(store::hash("s")),
            redirects: own(&["https://photos.example.org/cb?a=1"]),
            scopes: own(&["openid", "email", "groups", "profile", "offline_access"]),
            pkce: true,
            opens: vec![Opens {
                group: "user".into(),
                both: true,
            }],
            id_claims: own(&["groups"]),
            logout: None,
            hands_on: false,
            always_both: false,
            audience: vec![],
        }
    }

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    fn request() -> Request {
        let own = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        Request {
            client: "photos".into(),
            redirect: "https://photos.example.org/cb?a=1".into(),
            scopes: own(&["openid", "groups", "offline_access"]),
            state: String::new(),
            nonce: "n".into(),
            challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            prompt: Prompt::Any,
            max_age: None,
            hint: String::new(),
            at: 0,
        }
    }

    fn form(of: &[(&str, &str)]) -> HashMap<String, String> {
        of.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect()
    }

    fn with_code(code: &str, verifier: &str) -> HashMap<String, String> {
        form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", "https://photos.example.org/cb?a=1"),
            ("code_verifier", verifier),
        ])
    }

    fn renew(v: &Value) -> HashMap<String, String> {
        form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", v["refresh_token"].as_str().unwrap()),
        ])
    }

    #[test]
    fn each_app_in_its_own_way() {
        let mut open = client();
        (open.id, open.auth, open.secret_hash) = ("open".into(), Auth::None, None);
        let all = [client(), open];
        let f = |of: &[(&str, &str)]| form(of);
        assert!(who(&all, Some(("photos", "s")), &f(&[])).is_some());
        assert!(who(&all, None, &f(&[("client_id", "open")])).is_some());
        assert!(who(&all, Some(("photos", "x")), &f(&[])).is_none());
        assert!(
            who(&all, None, &f(&[("client_id", "photos"), ("client_secret", "s")])).is_none(),
            "the other way"
        );
        assert!(
            who(&all, None, &f(&[("client_id", "photos")])).is_none(),
            "without a secret"
        );
        assert!(
            who(&all, Some(("photos", "s")), &f(&[("client_id", "open")])).is_none(),
            "two names"
        );
        all.iter().for_each(|c| c.check().unwrap());
        let mut no = client();
        no.redirects = vec!["http://photos.example.org/".into()];
        assert!(no.check().is_err());
        no = client();
        no.secret_hash = None;
        assert!(no.check().is_err());
    }

    #[tokio::test]
    async fn codes_and_renewing() {
        let s = Store::memory().unwrap();
        s.change(|t| {
            let key = Key::read(include_str!("../tests/only-for-tests.pem"))?;
            let i = Issuer { key: &key, url: URL };
            let (c, clients) = (client(), [client()]);
            t.execute_batch("INSERT INTO people (id, name, state, created) VALUES ('a', 'ana', 'active', 0); INSERT INTO groups (person, name, listed) VALUES ('a', 'user', 1)")?;
            let both = Proved { at: 5, both: true };
            let new = |now| grant(t, &request(), "a", &both, "", now).map(|c| c.expose().to_string());
            let left = || t.query_row("SELECT count(*) FROM grants", [], |r| r.get::<_, i64>(0));

            let code = new(0)?;
            let mut other = client();
            other.id = "other".into();
            assert_eq!(token(t, &i, &other, &with_code(&code, VERIFIER), 1)?, NO, "another app's");
            let got = token(t, &i, &c, &with_code(&code, VERIFIER), 1)?.unwrap();
            let id = claims(&key, got["id_token"].as_str().unwrap())?;
            assert_eq!((&id["sub"], &id["aud"], &id["nonce"], &id["groups"], &id["auth_time"]), (&json!("a"), &json!("photos"), &json!("n"), &json!(["user"]), &json!(5)));
            assert!(id.get("email").is_none());
            let access = got["access_token"].as_str().unwrap();
            assert_eq!(userinfo(t, &clients, access, 2)?.unwrap(), json!({"sub": "a", "groups": ["user"]}));
            assert!(userinfo(t, &clients, access, 3601)?.is_none(), "after an hour");
            assert!(userinfo(t, &clients, got["refresh_token"].as_str().unwrap(), 2)?.is_none(), "not that kind");

            let next = token(t, &i, &c, &renew(&got), 10)?.unwrap();
            assert!(userinfo(t, &clients, access, 11)?.is_none(), "the old access token is replaced");
            assert_eq!(token(t, &i, &c, &renew(&got), 12)?, NO, "an old one");
            // Two tabs at once, or an answer that got lost: no more than that.
            let last = token(t, &i, &c, &renew(&next), 13)?.unwrap();
            assert_eq!(token(t, &i, &c, &renew(&got), 10 + GRACE)?, NO, "an old one, later");
            assert_eq!(token(t, &i, &c, &renew(&last), 41)?, NO, "and with it the whole family");
            assert_eq!(left()?, 0);

            let code = new(0)?;
            let got = token(t, &i, &c, &with_code(&code, VERIFIER), 1)?.unwrap();
            assert_eq!(token(t, &i, &c, &with_code(&code, VERIFIER), 2)?, NO, "a code twice");
            assert_eq!(token(t, &i, &c, &renew(&got), 3)?, NO, "ends what it gave");
            let code = new(0)?;
            assert_eq!(token(t, &i, &c, &with_code(&code, VERIFIER), CODE)?, NO, "too late");
            let code = new(0)?;
            assert_eq!(token(t, &i, &c, &with_code(&code, &VERIFIER.replace('d', "e")), 1)?, NO);
            assert_eq!(token(t, &i, &c, &with_code(&code, VERIFIER), 1)?, NO, "one try");

            // Renewing looks at the person again, and does not move the last day.
            let code = new(0)?;
            let mut got = token(t, &i, &c, &with_code(&code, VERIFIER), 1)?.unwrap();
            for day in (20..180).step_by(20) {
                got = token(t, &i, &c, &renew(&got), day * 86400)?.unwrap();
            }
            assert_eq!(token(t, &i, &c, &renew(&got), WHOLE)?, NO);
            let code = new(0)?;
            let got = token(t, &i, &c, &with_code(&code, VERIFIER), 1)?.unwrap();
            t.execute("DELETE FROM groups", [])?;
            assert!(userinfo(t, &clients, got["access_token"].as_str().unwrap(), 2)?.is_none());
            assert_eq!(token(t, &i, &c, &renew(&got), 2)?, NO, "not in the group any more");
            t.execute("INSERT INTO groups (person, name, listed) VALUES ('a', 'user', 1)", [])?;
            let one = grant(t, &request(), "a", &Proved { at: 0, both: false }, "", 0)?;
            assert_eq!(token(t, &i, &c, &with_code(one.expose(), VERIFIER), 1)?, NO, "this app wants both factors");
            // Signed in with a password while that was enough, and then the app asks for both always.
            let mut easy = client();
            easy.opens[0].both = false;
            let one = grant(t, &request(), "a", &Proved { at: 0, both: false }, "", 0)?;
            let got = token(t, &i, &easy, &with_code(one.expose(), VERIFIER), 1)?.unwrap();
            easy.always_both = true;
            assert!(userinfo(t, &[easy.clone()], got["access_token"].as_str().unwrap(), 2)?.is_none());
            assert_eq!(token(t, &i, &easy, &renew(&got), 2)?, NO, "not renewed");
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mail_reads_its_own_tokens() {
        let s = Store::memory().unwrap();
        s.change(|t| {
            let key = Key::read(include_str!("../tests/only-for-tests.pem"))?;
            let mut c = client();
            c.audience = vec!["mail-web".into(), "https://mail.example.org".into()];
            t.execute_batch("INSERT INTO people (id, name, state, created) VALUES ('a', 'ana', 'active', 0); INSERT INTO groups (person, name, listed) VALUES ('a', 'user', 1)")?;
            let code = grant(t, &request(), "a", &Proved { at: 0, both: true }, "", 0)?;
            let got = token(t, &Issuer { key: &key, url: URL }, &c, &with_code(code.expose(), VERIFIER), 1)?.unwrap();
            let access = got["access_token"].as_str().unwrap();
            assert_eq!(claims(&key, access)?["aud"], json!(["mail-web", "https://mail.example.org"]));
            assert!(userinfo(t, &[c.clone()], access, 2)?.is_some());
            revoke(t, &c, access)?;
            assert!(userinfo(t, &[c], access, 2)?.is_none());
            Ok(())
        })
        .await
        .unwrap();
    }
}
