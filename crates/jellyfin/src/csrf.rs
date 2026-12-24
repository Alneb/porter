// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cross-site request forgery guard for the gate's own forms.
//!
//! Every state-changing request is a POST that must pass BOTH checks:
//!
//! 1. `Origin` present and exactly the service's own origin. All `*.<domain>` apps are
//!    the same *site*, so SameSite cookies alone would let a compromised sibling app
//!    post here; the exact origin does not. A missing `Origin` is refused (these
//!    pages have no clients that are not browsers).
//!    `Sec-Fetch-Site`, when sent, must be `same-origin`.
//! 2. A form token: HMAC(process key, session id). It ties the form to the
//!    session that loaded it, needs no stored state, and is unreadable from another
//!    origin. The key is per process, so a restart only costs a form reload.

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct Csrf {
    key: [u8; 32],
}

impl Default for Csrf {
    fn default() -> Self {
        Self {
            key: crate::random_bytes::<32>(),
        }
    }
}

impl Csrf {
    /// The form token for the session `session_id`.
    // HMAC takes a key of any length; an empty token instead of a panic would match an empty form field.
    #[allow(clippy::expect_used)]
    pub fn token(&self, session_id: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC takes any key length");
        mac.update(session_id.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    /// Both checks of the module header. `origin` is `scheme://host[:port]`.
    pub fn check(&self, headers: &HeaderMap, origin: &str, session_id: &str, form_token: &str) -> bool {
        let token_ok = bool::from(self.token(session_id).as_bytes().ct_eq(form_token.as_bytes()));
        same_origin(headers, origin) && token_ok
    }
}

fn same_origin(headers: &HeaderMap, origin: &str) -> bool {
    let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok());
    h("origin").is_some_and(|o| o.trim_end_matches('/').eq_ignore_ascii_case(origin))
        && h("sec-fetch-site").is_none_or(|s| s == "same-origin")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn checks() {
        let c = Csrf::default();
        let t = c.token("sess");
        let o = "https://auth.example.com";
        assert!(c.check(&headers(&[("origin", "https://auth.example.com")]), o, "sess", &t));
        assert!(c.check(
            &headers(&[("origin", o), ("sec-fetch-site", "same-origin")]),
            o,
            "sess",
            &t
        ));
        // a sibling app on the same site
        assert!(!c.check(&headers(&[("origin", "https://files.example.com")]), o, "sess", &t));
        assert!(!c.check(
            &headers(&[("origin", o), ("sec-fetch-site", "same-site")]),
            o,
            "sess",
            &t
        ));
        // no Origin, wrong session, wrong token
        assert!(!c.check(&headers(&[]), o, "sess", &t));
        assert!(!c.check(&headers(&[("origin", o)]), o, "other", &t));
        assert!(!c.check(&headers(&[("origin", o)]), o, "sess", "00"));
        // another process (restart) has another key
        assert!(!Csrf::default().check(&headers(&[("origin", o)]), o, "sess", &t));
    }
}
