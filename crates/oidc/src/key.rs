// SPDX-License-Identifier: AGPL-3.0-or-later
//! The key that signs what apps get (RS256: the one kind all of them read).

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use ring::rand::SystemRandom;
use ring::rsa::{KeyPair, PublicKeyComponents};
use ring::signature::RSA_PKCS1_SHA256;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub struct Key {
    pair: KeyPair,
    n: String,
    e: String,
    id: String,
}

impl Key {
    /// PEM, either way of writing an RSA key: Authelia's is taken over as it is.
    pub fn read(pem: &str) -> Result<Self> {
        let body: String = pem.lines().map(str::trim).filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD
            .decode(body)
            .map_err(|_| anyhow!("the signing key is not PEM"))?;
        let pair = if pem.contains("BEGIN RSA PRIVATE KEY") {
            KeyPair::from_der(&der)
        } else {
            KeyPair::from_pkcs8(&der)
        };
        let pair = pair.map_err(|e| anyhow!("the signing key: {e}"))?;
        if pair.public().modulus_len() < 256 {
            bail!("the signing key is shorter than 2048 bits");
        }
        let c: PublicKeyComponents<Vec<u8>> = pair.public().into();
        let (n, e) = (B64.encode(c.n), B64.encode(c.e));
        // RFC 7638.
        let print = Sha256::digest(format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#));
        let id = format!("{}-rs256", hex::encode(&print[..4]));
        Ok(Key { pair, n, e, id })
    }

    pub fn public(&self) -> Value {
        json!({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.id, "n": self.n, "e": self.e}]})
    }

    pub fn sign(&self, kind: &str, claims: &Value) -> Result<String> {
        let head = json!({"alg": "RS256", "kid": self.id, "typ": kind}).to_string();
        let text = format!("{}.{}", B64.encode(head), B64.encode(claims.to_string()));
        let mut sig = vec![0; self.pair.public().modulus_len()];
        let done = self
            .pair
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), text.as_bytes(), &mut sig);
        done.map_err(|_| anyhow!("signing failed"))?;
        Ok(format!("{text}.{}", B64.encode(sig)))
    }
}

/// The claims of a signed text, if this key signed it. For our own tokens coming back.
pub fn claims(key: &Key, text: &str) -> Result<Value> {
    let (signed, sig) = text.rsplit_once('.').context("not a signed token")?;
    let public = PublicKeyComponents {
        n: B64.decode(&key.n)?,
        e: B64.decode(&key.e)?,
    };
    let good = public.verify(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        signed.as_bytes(),
        &B64.decode(sig)?,
    );
    good.map_err(|_| anyhow!("not signed by us"))?;
    let (_, body) = signed.split_once('.').context("not a signed token")?;
    Ok(serde_json::from_slice(&B64.decode(body)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_knows_its_own() {
        let k = Key::read(include_str!("../tests/only-for-tests.pem")).unwrap();
        let t = k.sign("JWT", &json!({"sub": "a"})).unwrap();
        assert_eq!(claims(&k, &t).unwrap()["sub"], "a");
        let (body, sig) = t.rsplit_once('.').unwrap();
        assert!(claims(&k, &format!("{body}x.{sig}")).is_err());
        assert!(claims(&k, "a.b.c").is_err() && Key::read("x").is_err());
    }
}
