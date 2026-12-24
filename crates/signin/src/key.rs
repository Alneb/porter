// SPDX-License-Identifier: AGPL-3.0-or-later
//! Passkeys and security keys.
//!
//! The same key does two jobs. Alone, without a name, it signs somebody in and counts as two
//! factors: then the key itself must have checked the person (a PIN, a finger), and said so (2).
//! After a password it is the second factor, and touching it is enough.
//!
//! A prompt is two requests: a fresh challenge, and the signed answer. What was asked is kept here
//! in memory, for one answer, a few minutes, and only the browser it was asked of.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use store::{Kind, OptionalExtension, Transaction, params};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    AuthenticationResult, DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, SecurityKey, SecurityKeyAuthentication, Webauthn,
    WebauthnBuilder, WebauthnError,
};

const LASTS: i64 = 180;
const PROMPT: Duration = Duration::from_secs(120);
/// Open prompts, all browsers together. Strangers can open them (signing in with a key alone), so
/// a full table drops the oldest instead of refusing the next.
const MOST: usize = 4096;
const PER_BROWSER: usize = 4;
pub const PER_PERSON: usize = 20;

enum Asked {
    Add(String, PasskeyRegistration),
    Alone(DiscoverableAuthentication),
    Second(String, SecurityKeyAuthentication),
}

struct Prompt {
    browser: [u8; 32],
    until: i64,
    asked: Asked,
}

pub struct Keys {
    wa: Webauthn,
    /// The oldest first.
    open: Mutex<Vec<(String, Prompt)>>,
}

/// What the browser gets: the prompt's id and the options for `navigator.credentials`.
pub struct Ask {
    pub id: String,
    pub options: Value,
}

/// A key that answered rightly. It counts once `used` has looked it up again in the same change.
pub struct Answer {
    cred_id: Vec<u8>,
    result: AuthenticationResult,
    /// The key checked the person.
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub id: String,
    pub name: String,
    pub created: i64,
    pub used: Option<i64>,
    cred: String,
}

/// The key's counter did not go up: somebody may have a copy of it. Whose it is.
#[derive(Debug)]
pub struct Copied(pub String);

impl std::fmt::Display for Copied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the key's counter did not go up")
    }
}

impl std::error::Error for Copied {}

fn refused(e: WebauthnError, person: &str) -> anyhow::Error {
    match e {
        WebauthnError::CredentialPossibleCompromise => Copied(person.into()).into(),
        e => anyhow!("the key's answer was refused: {e}"),
    }
}

impl Keys {
    /// `domain`: what the keys are made for. `origin`: porter's own address, on or under it.
    pub fn new(domain: &str, origin: &str) -> Result<Self> {
        let origin = Url::parse(origin).with_context(|| format!("porter's address {origin}"))?;
        let wa = WebauthnBuilder::new(domain, &origin)
            .and_then(|b| b.rp_name(domain).timeout(PROMPT).build())
            .map_err(|e| anyhow!("keys for {domain} at {origin}: {e}"))?;
        let open = Mutex::default();
        Ok(Keys { wa, open })
    }

    fn keep(&self, browser: &str, asked: Asked, now: i64) -> Result<String> {
        let browser = store::hash(browser);
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.retain(|(_, p)| p.until > now);
        let mine = |p: &Prompt| p.browser == browser;
        if open.iter().filter(|(_, p)| mine(p)).count() >= PER_BROWSER {
            if let Some(oldest) = open.iter().position(|(_, p)| mine(p)) {
                open.remove(oldest);
            }
        } else if open.len() >= MOST {
            // Strangers can ask to sign in as often as they like; that must not push out what somebody signed in is
            // being asked.
            let stranger = open.iter().position(|(_, p)| matches!(p.asked, Asked::Alone(_)));
            open.remove(stranger.unwrap_or(0));
        }
        let id = store::new_id()?;
        let until = now + LASTS;
        let p = Prompt { browser, until, asked };
        open.push((id.clone(), p));
        Ok(id)
    }

    /// Takes the prompt out: used up, whatever comes next.
    fn take(&self, id: &str, browser: &str, now: i64) -> Result<Asked> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let at = open.iter().position(|(i, _)| i == id);
        match at.map(|at| open.remove(at).1) {
            Some(p) if p.browser == store::hash(browser) && p.until > now => Ok(p.asked),
            _ => bail!("no such prompt, or too late"),
        }
    }

    /// `browser`: a cookie's value; the answer must come with the same one.
    pub fn ask_new(&self, browser: &str, person: &str, name: &str, have: &[Key], now: i64) -> Result<Ask> {
        if have.len() >= PER_PERSON {
            bail!("too many keys");
        }
        let have = have.iter().map(|k| Ok(k.passkey()?.cred_id().clone()));
        let have = have.collect::<Result<Vec<_>>>()?;
        let (options, state) = self
            .wa
            .start_passkey_registration(handle(person)?, name, name, Some(have))
            .map_err(|e| anyhow!("asking for a new key: {e}"))?;
        let mut options = serde_json::to_value(options)?;
        // So that it can be used without a name; a key without room for that still works after a
        // password.
        if let Some(s) = options.pointer_mut("/publicKey/authenticatorSelection") {
            s["residentKey"] = json!("preferred");
        }
        let id = self.keep(browser, Asked::Add(person.into(), state), now)?;
        Ok(Ask { id, options })
    }

    /// To be saved with `add`.
    pub fn answer_new(&self, id: &str, browser: &str, person: &str, answer: &str, now: i64) -> Result<Passkey> {
        let Asked::Add(whose, state) = self.take(id, browser, now)? else {
            bail!("a prompt for something else");
        };
        if whose != person {
            bail!("a prompt for somebody else");
        }
        let answer: RegisterPublicKeyCredential = serde_json::from_str(answer).context("the browser's answer")?;
        self.wa
            .finish_passkey_registration(&answer, &state)
            .map_err(|e| anyhow!("a new key was not accepted: {e}"))
    }

    /// Signing in with a key alone.
    pub fn ask_alone(&self, browser: &str, now: i64) -> Result<Ask> {
        let (options, state) = self
            .wa
            .start_discoverable_authentication()
            .map_err(|e| anyhow!("asking for a passkey: {e}"))?;
        let mut options = serde_json::to_value(options)?;
        // The library means it for suggestions in the name field; here a button asks.
        if let Some(o) = options.as_object_mut() {
            o.remove("mediation");
        }
        let id = self.keep(browser, Asked::Alone(state), now)?;
        Ok(Ask { id, options })
    }

    /// Whose key is it? `find` looks it up by the name the key gave (see `by_cred`).
    pub async fn answer_alone<F>(
        &self,
        id: &str,
        browser: &str,
        answer: &str,
        now: i64,
        find: impl FnOnce(Vec<u8>) -> F,
    ) -> Result<(String, Answer)>
    where
        F: Future<Output = Result<Option<Found>>>,
    {
        let Asked::Alone(state) = self.take(id, browser, now)? else {
            bail!("a prompt for something else");
        };
        let answer: PublicKeyCredential = serde_json::from_str(answer).context("the browser's answer")?;
        let cred_id = answer.get_credential_id().to_vec();
        let found = find(cred_id.clone()).await?.context("not a key of ours")?;
        // The key names an account too. A mismatch means the browser put this together.
        if answer.get_user_unique_id() != Some(&found.handle[..]) {
            bail!("the key says it is for somebody else");
        }
        let key: Passkey = serde_json::from_str(&found.cred)?;
        let result = self
            .wa
            .finish_discoverable_authentication_v2(&answer, state, DiscoverableKey::from(&key))
            .map_err(|e| refused(e, &found.person))?;
        if !result.user_verified() {
            bail!("the key did not check who was there");
        }
        let a = Answer {
            cred_id,
            verified: true,
            result,
        };
        Ok((found.person, a))
    }

    /// The second factor for `person`, or a fresh proof that it is still them.
    pub fn ask_second(&self, browser: &str, person: &str, have: &[Key], now: i64) -> Result<Ask> {
        let keys = have.iter().map(Key::security_key);
        let keys = keys.collect::<Result<Vec<_>>>()?;
        let (options, state) = self
            .wa
            .start_securitykey_authentication(&keys)
            .map_err(|e| anyhow!("asking for a key: {e}"))?;
        let id = self.keep(browser, Asked::Second(person.into(), state), now)?;
        let options = serde_json::to_value(options)?;
        Ok(Ask { id, options })
    }

    pub fn answer_second(&self, id: &str, browser: &str, person: &str, answer: &str, now: i64) -> Result<Answer> {
        let Asked::Second(whose, state) = self.take(id, browser, now)? else {
            bail!("a prompt for something else");
        };
        if whose != person {
            bail!("a prompt for somebody else");
        }
        let answer: PublicKeyCredential = serde_json::from_str(answer).context("the browser's answer")?;
        let result = self
            .wa
            .finish_securitykey_authentication(&answer, &state)
            .map_err(|e| refused(e, person))?;
        Ok(Answer {
            cred_id: result.cred_id().to_vec(),
            verified: result.user_verified(),
            result,
        })
    }
}

/// Who a key made here says it is for: the person's id, which is 16 random bytes already.
fn handle(person: &str) -> Result<Uuid> {
    // With or without dashes: those from Authelia have them.
    Uuid::parse_str(person).context("a person's id")
}

impl Key {
    fn passkey(&self) -> Result<Passkey> {
        serde_json::from_str(&self.cred).context("a stored key")
    }

    /// The library keeps both kinds the same way; only what it asks of them differs. A key made here was
    /// made to check who is there, and the library would hold it to that. After a password a touch is
    /// enough, so this copy, for this one question, does not say so.
    fn security_key(&self) -> Result<SecurityKey> {
        let mut key: Value = serde_json::from_str(&self.cred).context("a stored key")?;
        let policy = key.pointer_mut("/cred/registration_policy").context("a stored key")?;
        *policy = json!("discouraged");
        serde_json::from_value(key).context("a stored key")
    }
}

pub fn add(t: &Transaction, person: &str, name: &str, key: &Passkey, now: i64) -> Result<()> {
    let have: i64 = t.query_row("SELECT count(*) FROM keys WHERE person = ?1", [person], |r| r.get(0))?;
    if usize::try_from(have)? >= PER_PERSON {
        bail!("too many keys");
    }
    let cred_id: &[u8] = key.cred_id().as_ref();
    // A key belongs to one account: the same one again, here or elsewhere, is refused by the table.
    t.execute(
        "INSERT INTO keys (id, cred_id, person, handle, cred, name, created)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            store::new_id()?,
            cred_id,
            person,
            handle(person)?.as_bytes(),
            serde_json::to_string(key)?,
            name,
            now
        ],
    )
    .context("saving a key")?;
    Ok(())
}

/// A key made at another program for the same address, as that one kept it.
pub struct Carried<'a> {
    pub cred_id: Vec<u8>,
    /// COSE, as the key gave it.
    pub public: &'a [u8],
    pub counter: u32,
    pub verified: bool,
    pub may_be_copied: bool,
    pub is_copied: bool,
    /// Who the key says it is for: what the other program called them.
    pub handle: Vec<u8>,
    pub name: &'a str,
    pub created: i64,
    pub used: Option<i64>,
}

pub fn carry(t: &Transaction, person: &str, k: &Carried) -> Result<()> {
    use webauthn_rs_core::proto::{AttestationFormat, COSEKey, Credential, ParsedAttestation, UserVerificationPolicy};
    let public: serde_cbor_2::Value = serde_cbor_2::from_slice(k.public).context("its public key")?;
    let cred = Credential {
        cred_id: k.cred_id.clone(),
        cred: COSEKey::try_from(&public).map_err(|e| anyhow!("its public key: {e}"))?,
        counter: k.counter,
        transports: None,
        user_verified: k.verified,
        backup_eligible: k.may_be_copied,
        backup_state: k.is_copied,
        // Alone, it is asked to check who is there all the same (`answer_alone`).
        registration_policy: UserVerificationPolicy::Discouraged_DO_NOT_USE,
        extensions: Default::default(),
        attestation: ParsedAttestation::default(),
        attestation_format: AttestationFormat::None,
    };
    let cred = json!({"cred": cred}).to_string();
    // Reads back as the library's own.
    let _: Passkey = serde_json::from_str(&cred)?;
    t.execute(
        "INSERT INTO keys (id, cred_id, person, handle, cred, name, created, used)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            store::new_id()?,
            k.cred_id,
            person,
            k.handle,
            cred,
            k.name,
            k.created,
            k.used
        ],
    )
    .context("saving a key")?;
    Ok(())
}

pub fn of(t: &Transaction, person: &str) -> Result<Vec<Key>> {
    let mut q =
        t.prepare_cached("SELECT id, name, created, used, cred FROM keys WHERE person = ?1 ORDER BY created, id")?;
    let keys = q.query_map([person], |r| {
        Ok(Key {
            id: r.get(0)?,
            name: r.get(1)?,
            created: r.get(2)?,
            used: r.get(3)?,
            cred: r.get(4)?,
        })
    })?;
    Ok(keys.collect::<Result<_, _>>()?)
}

pub struct Found {
    pub person: String,
    handle: Vec<u8>,
    cred: String,
}

pub fn by_cred(t: &Transaction, cred_id: &[u8]) -> Result<Option<Found>> {
    let found = t.query_row(
        "SELECT person, handle, cred FROM keys WHERE cred_id = ?1",
        [cred_id],
        |r| {
            Ok(Found {
                person: r.get(0)?,
                handle: r.get(1)?,
                cred: r.get(2)?,
            })
        },
    );
    Ok(found.optional()?)
}

pub const COPIED: &str = "a key was refused because its counter did not go up: there may be a copy of it";

/// In the change that lets somebody in: the key is still theirs, and its counter went up.
/// `false`: removed meanwhile, or a copy of the key was used.
pub fn used(t: &Transaction, person: &str, a: &Answer, now: i64) -> Result<bool> {
    let row = t
        .query_row(
            "SELECT id, cred FROM keys WHERE cred_id = ?1 AND person = ?2",
            params![a.cred_id, person],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    let Some((id, cred)) = row else {
        return Ok(false);
    };
    let before: Value = serde_json::from_str(&cred)?;
    let counter = before["cred"]["counter"].as_u64().unwrap_or(0);
    let now_at = u64::from(a.result.counter());
    if (counter > 0 || now_at > 0) && now_at <= counter {
        store::ring(t, now, person, Kind::Refused, COPIED, "")?;
        return Ok(false);
    }
    let mut key: Passkey = serde_json::from_str(&cred)?;
    key.update_credential(&a.result);
    t.execute(
        "UPDATE keys SET cred = ?2, used = ?3 WHERE id = ?1",
        params![id, serde_json::to_string(&key)?, now],
    )?;
    Ok(true)
}

pub fn rename(t: &Transaction, person: &str, id: &str, name: &str) -> Result<()> {
    let q = "UPDATE keys SET name = ?3 WHERE id = ?2 AND person = ?1";
    t.execute(q, [person, id, name])?;
    Ok(())
}

pub fn remove(t: &Transaction, person: &str, id: &str) -> Result<bool> {
    let q = "DELETE FROM keys WHERE id = ?2 AND person = ?1";
    Ok(t.execute(q, params![person, id])? == 1)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::session::tests::with_ana;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use sha2::{Digest, Sha256};
    use store::Store;

    const DOMAIN: &str = "example.org";
    const ORIGIN: &str = "https://auth.example.org";

    /// A security key in software.
    pub struct Soft {
        key: SigningKey,
        id: Vec<u8>,
        pub handle: Vec<u8>,
        pub counter: u32,
        pub verifies: bool,
        pub origin: String,
    }

    impl Soft {
        pub fn new(n: u8) -> Self {
            Soft {
                key: SigningKey::from_slice(&[n; 32]).unwrap(),
                id: vec![n; 32],
                handle: Vec::new(),
                counter: 0,
                verifies: true,
                origin: ORIGIN.into(),
            }
        }

        fn data(&self, new: bool) -> Vec<u8> {
            let mut d = Sha256::digest(DOMAIN).to_vec();
            d.push(1 | (u8::from(self.verifies) << 2) | (u8::from(new) << 6));
            d.extend(self.counter.to_be_bytes());
            d
        }

        fn client(&self, kind: &str, ask: &Ask) -> Vec<u8> {
            let c = &ask.options["publicKey"]["challenge"];
            json!({"type": kind, "challenge": c, "origin": self.origin, "crossOrigin": false})
                .to_string()
                .into_bytes()
        }

        pub fn make(&mut self, ask: &Ask) -> String {
            let user = ask.options["publicKey"]["user"]["id"].as_str().unwrap();
            self.handle = B64.decode(user).unwrap();
            let point = self.key.verifying_key().to_encoded_point(false);
            let mut d = self.data(true);
            d.extend([0; 16]);
            d.extend((self.id.len() as u16).to_be_bytes());
            d.extend(&self.id);
            d.extend(b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20");
            d.extend(point.x().unwrap());
            d.extend(b"\x22\x58\x20");
            d.extend(point.y().unwrap());
            // {"fmt": "none", "attStmt": {}, "authData": d}
            let mut o = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x59".to_vec();
            o.extend((d.len() as u16).to_be_bytes());
            o.extend(d);
            let id = B64.encode(&self.id);
            json!({"id": id, "rawId": id, "type": "public-key", "extensions": {}, "response": {
                "attestationObject": B64.encode(o),
                "clientDataJSON": B64.encode(self.client("webauthn.create", ask)),
            }})
            .to_string()
        }

        pub fn sign(&mut self, ask: &Ask) -> String {
            self.counter += 1;
            let (d, c) = (self.data(false), self.client("webauthn.get", ask));
            let mut m = d.clone();
            m.extend(Sha256::digest(&c));
            let s: Signature = self.key.sign(&m);
            let id = B64.encode(&self.id);
            json!({"id": id, "rawId": id, "type": "public-key", "extensions": {}, "response": {
                "authenticatorData": B64.encode(d), "clientDataJSON": B64.encode(c),
                "signature": B64.encode(s.to_der()), "userHandle": B64.encode(&self.handle),
            }})
            .to_string()
        }
    }

    fn keys() -> Keys {
        Keys::new(DOMAIN, ORIGIN).unwrap()
    }

    async fn with_key() -> (Store, String, Keys, Soft) {
        let ((s, ana), k, mut soft) = (with_ana().await, keys(), Soft::new(5));
        let ask = k.ask_new("b", &ana, "ana", &[], 0).unwrap();
        let a = &ask.options["publicKey"]["authenticatorSelection"];
        assert_eq!(a["userVerification"], "required");
        assert_eq!(a["residentKey"], "preferred");
        let new = k.answer_new(&ask.id, "b", &ana, &soft.make(&ask), 1);
        let (new, who) = (new.unwrap(), ana.clone());
        s.change(move |t| add(t, &who, "YubiKey", &new, 1)).await.unwrap();
        (s, ana, k, soft)
    }

    async fn alone(s: &Store, k: &Keys, ask: &Ask, answer: &str) -> Result<(String, Answer)> {
        let find = |c: Vec<u8>| s.change(move |t| by_cred(t, &c));
        k.answer_alone(&ask.id, "b", answer, 2, find).await
    }

    #[tokio::test]
    async fn alone_it_is_two_factors() {
        let (s, ana, k, mut soft) = with_key().await;
        let ask = k.ask_alone("b", 2).unwrap();
        assert_eq!(ask.options["publicKey"]["userVerification"], "required");
        assert!(ask.options.get("mediation").is_none());
        let (who, a) = alone(&s, &k, &ask, &soft.sign(&ask)).await.unwrap();
        assert!(who == ana && a.verified);
        s.change(move |t| {
            assert!(used(t, &who, &a, 3)?);
            assert!(!used(t, &who, &a, 3)?, "the same count twice: a copy");
            assert_eq!(of(t, &who)?[0].used, Some(3));
            assert!(remove(t, &who, &of(t, &who)?[0].id)?);
            assert!(!used(t, &who, &a, 3)?, "removed meanwhile");
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn alone_it_must_check_the_person() {
        let (s, _, k, mut soft) = with_key().await;
        soft.verifies = false;
        let ask = k.ask_alone("b", 2).unwrap();
        assert!(alone(&s, &k, &ask, &soft.sign(&ask)).await.is_err());
        soft.verifies = true;
        let ask = k.ask_alone("b", 2).unwrap();
        soft.handle = vec![9; 16];
        assert!(alone(&s, &k, &ask, &soft.sign(&ask)).await.is_err(), "for another");
        let ask = k.ask_alone("b", 2).unwrap();
        let other = &mut Soft::new(6);
        assert!(alone(&s, &k, &ask, &other.sign(&ask)).await.is_err(), "unknown");
    }

    #[tokio::test]
    async fn after_a_password_a_touch_is_enough() {
        let (s, ana, k, mut soft) = with_key().await;
        soft.verifies = false;
        let who = ana.clone();
        let have = s.change(move |t| of(t, &who)).await.unwrap();
        let ask = k.ask_second("b", &ana, &have, 2).unwrap();
        let answer = soft.sign(&ask);
        let a = k.answer_second(&ask.id, "b", &ana, &answer, 3).unwrap();
        assert!(!a.verified);
        assert!(k.answer_second(&ask.id, "b", &ana, &answer, 3).is_err(), "twice");

        soft.origin = "https://auth.example.net".into();
        let ask = k.ask_second("b", &ana, &have, 2).unwrap();
        let elsewhere = soft.sign(&ask);
        assert!(k.answer_second(&ask.id, "b", &ana, &elsewhere, 3).is_err());
    }

    /// Made at Authelia, kept as it keeps them, and used here: alone and after a password.
    #[tokio::test]
    async fn a_key_from_elsewhere() {
        let ((s, ana), k, mut soft) = (with_ana().await, keys(), Soft::new(9));
        let point = soft.key.verifying_key().to_encoded_point(false);
        let mut public = b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20".to_vec();
        public.extend(point.x().unwrap());
        public.extend(b"\x22\x58\x20");
        public.extend(point.y().unwrap());
        // Authelia's names for people are 64 letters.
        soft.handle = vec![b'x'; 64];
        soft.counter = 7;
        let (id, handle, who) = (soft.id.clone(), soft.handle.clone(), ana.clone());
        let put = move |t: &Transaction| {
            let key = Carried {
                cred_id: id,
                public: &public,
                counter: 7,
                verified: false,
                may_be_copied: false,
                is_copied: false,
                handle,
                name: "YubiKey",
                created: 1,
                used: None,
            };
            carry(t, &who, &key)?;
            of(t, &who)
        };
        let have = s.change(put).await.unwrap();
        let ask = k.ask_alone("b", 1).unwrap();
        let answer = soft.sign(&ask);
        let (person, a) = alone(&s, &k, &ask, &answer).await.unwrap();
        assert!(person == ana && a.verified);
        soft.verifies = false;
        let ask = k.ask_alone("b", 1).unwrap();
        let answer = soft.sign(&ask);
        assert!(
            alone(&s, &k, &ask, &answer).await.is_err(),
            "alone, a touch is not enough"
        );
        let ask = k.ask_second("b", &ana, &have, 2).unwrap();
        let answer = soft.sign(&ask);
        let a = k.answer_second(&ask.id, "b", &ana, &answer, 3).unwrap();
        let who = ana.clone();
        assert!(s.change(move |t| used(t, &who, &a, 3)).await.unwrap());
    }

    #[tokio::test]
    async fn a_prompt_is_for_one_browser_person_job_and_time() {
        let (_, ana, k, mut soft) = with_key().await;
        let ask = || k.ask_alone("b", 100).unwrap().id;
        assert!(k.take(&ask(), "b", 101).is_ok());
        assert!(k.take(&ask(), "another", 101).is_err());
        assert!(k.take(&ask(), "b", 100 + LASTS).is_err());
        let new = k.ask_new("b", &ana, "ana", &[], 100).unwrap();
        let answer = soft.make(&new);
        let bob = store::new_id().unwrap();
        assert!(k.answer_new(&new.id, "b", &bob, &answer, 101).is_err());
        let new = k.ask_new("b", &ana, "ana", &[], 100).unwrap();
        assert!(k.answer_second(&new.id, "b", &ana, &soft.sign(&new), 101).is_err());

        let first = ask();
        let second = ask();
        for _ in 1..PER_BROWSER {
            ask();
        }
        assert!(k.take(&second, "b", 101).is_ok());
        assert!(k.take(&first, "b", 101).is_err(), "one browser keeps its newest few");
        for i in 0..MOST + 10 {
            k.ask_alone(&format!("x{i}"), 100).unwrap();
        }
        assert!(k.open.lock().unwrap().len() <= MOST);
    }

    #[tokio::test]
    async fn one_key_one_account() {
        let (s, ana, k, mut soft) = with_key().await;
        let ask = k.ask_new("b", &ana, "ana", &[], 2).unwrap();
        let again = k.answer_new(&ask.id, "b", &ana, &soft.make(&ask), 2).unwrap();
        assert!(s.change(move |t| add(t, &ana, "again", &again, 2)).await.is_err());
        assert!(Keys::new("example.org", "https://auth.example.net").is_err());
    }
}
