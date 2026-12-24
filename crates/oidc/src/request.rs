// SPDX-License-Identifier: AGPL-3.0-or-later
//! What an app asks for, checked. Where to answer is known first: before that, nothing is sent anywhere.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::Client;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Prompt {
    #[default]
    Any,
    None,
    Login,
    Select,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub client: String,
    pub redirect: String,
    pub scopes: Vec<String>,
    pub state: String,
    pub nonce: String,
    pub challenge: String,
    pub prompt: Prompt,
    pub max_age: Option<i64>,
    /// Puts an account first, no more.
    pub hint: String,
    pub at: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Bad {
    /// Unknown app or address: told to the person, never to the address.
    Here(&'static str),
    /// Told to the app: its answer address with the error.
    There(String),
}

/// Each name once: with two, we and somebody else might read different ones.
pub fn once(text: &str) -> Option<HashMap<String, String>> {
    let mut all = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(text.as_bytes()) {
        // RFC 8707 allows several; we do not go by it.
        if k != "resource" && all.insert(k.into_owned(), v.into_owned()).is_some() {
            return None;
        }
    }
    Some(all)
}

impl Request {
    pub fn read(clients: &[Client], query: &str, issuer: &str, now: i64) -> Result<Self, Bad> {
        let q = once(query).ok_or(Bad::Here("something is in the address twice"))?;
        let get = |k: &str| q.get(k).cloned().unwrap_or_default();
        let c = clients
            .iter()
            .find(|c| c.id == get("client_id"))
            .ok_or(Bad::Here("unknown app"))?;
        let redirect = get("redirect_uri");
        if !c.redirects.contains(&redirect) {
            return Err(Bad::Here("this app did not register that address"));
        }
        let state = get("state");
        let bad = |code: &str| {
            Err(Bad::There(answer(
                &redirect,
                &[("error", code), ("state", &state), ("iss", issuer)],
            )))
        };
        if state.len() > 2048 || get("nonce").len() > 2048 {
            return bad("invalid_request");
        }
        if q.contains_key("request") || q.contains_key("request_uri") {
            return bad("request_not_supported");
        }
        if get("response_type") != "code" || !["", "query"].contains(&&get("response_mode")[..]) {
            return bad("unsupported_response_type");
        }
        let scopes: Vec<String> = get("scope").split_whitespace().map(String::from).collect();
        if !scopes.iter().any(|s| s == "openid") || !scopes.iter().all(|s| c.scopes.contains(s)) {
            return bad("invalid_scope");
        }
        let challenge = get("code_challenge");
        let good = challenge.len() == 43 && B64.decode(&challenge).is_ok() && get("code_challenge_method") == "S256";
        if if challenge.is_empty() { c.pkce } else { !good } {
            return bad("invalid_request");
        }
        // Several may be asked for. Consent is never needed: only listed apps come here.
        let prompt = get("prompt");
        let mut asked: Vec<_> = prompt.split_whitespace().filter(|p| *p != "consent").collect();
        asked.sort_unstable();
        let prompt = match asked[..] {
            [] => Prompt::Any,
            ["none"] if prompt == "none" => Prompt::None,
            // Signing in again shows the accounts as well.
            ["login"] | ["login", "select_account"] => Prompt::Login,
            ["select_account"] => Prompt::Select,
            _ => return bad("invalid_request"),
        };
        let max_age = match q.get("max_age").map(|m| m.parse::<i64>()) {
            None => None,
            Some(Ok(n)) if n >= 0 => Some(n),
            Some(_) => return bad("invalid_request"),
        };
        Ok(Request {
            client: c.id.clone(),
            redirect,
            scopes,
            state,
            nonce: get("nonce"),
            challenge,
            prompt,
            max_age,
            hint: get("login_hint"),
            at: now,
        })
    }

    pub fn has(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    /// A proof given at `proved` is too old for what the app asks.
    pub fn too_old(&self, proved: i64) -> bool {
        // Not before this very request; one second is the clock's grain.
        (self.prompt == Prompt::Login && proved < self.at)
            || self.max_age.is_some_and(|m| self.at.saturating_sub(proved) > m)
    }

    pub fn error(&self, code: &str, issuer: &str) -> String {
        answer(
            &self.redirect,
            &[("error", code), ("state", &self.state), ("iss", issuer)],
        )
    }

    pub fn code(&self, code: &str, issuer: &str) -> String {
        answer(
            &self.redirect,
            &[("code", code), ("state", &self.state), ("iss", issuer)],
        )
    }
}

/// `redirect` is one the app registered.
fn answer(redirect: &str, with: &[(&str, &str)]) -> String {
    let Ok(mut u) = Url::parse(redirect) else {
        return "/".into();
    };
    u.query_pairs_mut()
        .extend_pairs(with.iter().filter(|(_, v)| !v.is_empty()));
    u.into()
}

/// RFC 7636. A verifier for a code made without a challenge is wrong too.
pub fn verifier_fits(challenge: &str, verifier: &str) -> bool {
    if challenge.is_empty() || verifier.is_empty() {
        return challenge.is_empty() && verifier.is_empty();
    }
    let good = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    (43..=128).contains(&verifier.len())
        && verifier.bytes().all(good)
        && bool::from(
            B64.encode(Sha256::digest(verifier))
                .as_bytes()
                .ct_eq(challenge.as_bytes()),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_asked_rightly() {
        let c = [crate::tests::client()];
        let read = |q: &str| Request::read(&c, q, "https://auth.example.org", 100);
        // RFC 7636, appendix B.
        let ch = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let good = format!(
            "client_id=photos&redirect_uri=https%3A%2F%2Fphotos.example.org%2Fcb%3Fa%3D1&response_type=code&scope=openid+email&state=s%26t&code_challenge={ch}&code_challenge_method=S256"
        );
        let r = read(&good).unwrap();
        assert_eq!(
            r.code("c", "https://auth.example.org"),
            "https://photos.example.org/cb?a=1&code=c&state=s%26t&iss=https%3A%2F%2Fauth.example.org"
        );
        assert!(verifier_fits(
            &r.challenge,
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        ));
        assert!(!verifier_fits(
            &r.challenge,
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXj"
        ));
        assert!(!verifier_fits(ch, "") && !verifier_fits("", "x") && verifier_fits("", ""));
        for (from, to) in [
            ("client_id=photos", "client_id=x"),
            ("%2Fcb%3F", "%2Fcb%2F%3F"),
            ("photos.example.org", "photos.example.org.evil.net"),
            ("state=", "client_id=photos&state="),
        ] {
            assert!(matches!(read(&good.replacen(from, to, 1)), Err(Bad::Here(_))), "{to}");
        }
        for (from, to, why) in [
            ("response_type=code", "response_type=token", "unsupported_response_type"),
            ("openid+email", "email", "invalid_scope"),
            ("openid+email", "openid+root", "invalid_scope"),
            ("=S256", "=plain", "invalid_request"),
            ("&code_challenge_method=S256", "", "invalid_request"),
            ("state=", "prompt=none+login&state=", "invalid_request"),
            ("state=", "max_age=-1&state=", "invalid_request"),
        ] {
            let Err(Bad::There(u)) = read(&good.replacen(from, to, 1)) else {
                panic!("{to}")
            };
            assert!(
                u.starts_with("https://photos.example.org/cb?a=1&error=") && u.contains(why),
                "{u}"
            );
        }
        assert!(
            matches!(
                read(&good.replace(&format!("&code_challenge={ch}&code_challenge_method=S256"), "")),
                Err(Bad::There(_))
            ),
            "PKCE is asked of this app"
        );
    }

    #[test]
    fn how_old_a_proof_may_be() {
        let mut r = Request {
            client: String::new(),
            redirect: String::new(),
            scopes: vec![],
            state: String::new(),
            nonce: String::new(),
            challenge: String::new(),
            prompt: Prompt::Any,
            max_age: None,
            hint: String::new(),
            at: 100,
        };
        assert!(!r.too_old(0));
        r.max_age = Some(60);
        assert!(r.too_old(39) && !r.too_old(40) && !r.too_old(120));
        r.prompt = Prompt::Login;
        assert!(r.too_old(99) && !r.too_old(100));
    }
}
