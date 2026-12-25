// SPDX-License-Identifier: AGPL-3.0-or-later
//! Everybody out of Authelia and latchkey, once, into an empty porter (docs/MOVING.md). It reads copies,
//! changes nothing in them, and does all of it or nothing. What it does not know, it does not guess:
//! another database version, another kind of password or an unknown field ends it.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use people::about::{FIELDS, good};
use ring::{aead, hkdf};
use serde::Deserialize;
use signin::key::Carried;
use store::sqlite::{Connection, OpenFlags};
use store::{Kind, Seal, Transaction, note, params};
use zeroize::Zeroizing;

/// The one database version this was tried with (Authelia 4.39.28).
const VERSION: i64 = 29;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Users {
    users: BTreeMap<String, User>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    password: String,
    displayname: String,
    email: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    disabled: bool,
    address: Option<Address>,
    phone_number: Option<String>,
    phone_extension: Option<String>,
    given_name: Option<String>,
    middle_name: Option<String>,
    family_name: Option<String>,
    nickname: Option<String>,
    gender: Option<String>,
    birthdate: Option<String>,
    locale: Option<String>,
    zoneinfo: Option<String>,
    website: Option<String>,
    profile: Option<String>,
    picture: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Address {
    #[serde(default)]
    street_address: String,
    #[serde(default)]
    locality: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    postal_code: String,
    #[serde(default)]
    country: String,
}

impl User {
    fn about(&self, name: &str) -> Vec<(&'static str, String)> {
        let address = self.address.as_ref().map(|a| {
            let town = format!("{} {}", a.postal_code, a.locality);
            let lines = [a.street_address.trim(), town.trim(), a.region.trim(), a.country.trim()];
            let lines: Vec<_> = lines.into_iter().filter(|l| !l.is_empty()).collect();
            lines.join("\n")
        });
        let shown = Some(self.displayname.clone()).filter(|d| d != name);
        let of = |field: &str| match field {
            "name" => shown.clone(),
            "given_name" => self.given_name.clone(),
            "middle_name" => self.middle_name.clone(),
            "family_name" => self.family_name.clone(),
            "nickname" => self.nickname.clone(),
            "gender" => self.gender.clone(),
            "birthdate" => self.birthdate.clone(),
            "phone_number" => self.phone_number.clone(),
            "address" => address.clone(),
            "locale" => self.locale.clone(),
            "zoneinfo" => self.zoneinfo.clone(),
            "website" => self.website.clone(),
            "profile" => self.profile.clone(),
            "picture" => self.picture.clone(),
            _ => None,
        };
        let all = FIELDS.iter().filter_map(|(f, _)| Some((*f, of(f)?.trim().to_string())));
        all.filter(|(_, v)| !v.is_empty()).collect()
    }
}

/// Authelia's storage encryption since its database version 26: each value is bound to its row.
struct Storage(aead::LessSafeKey);

impl Storage {
    fn new(key: &str) -> Result<Self> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(key.as_bytes());
        let info = [&b"authelia:kdf:storage:encryption_key:v1"[..]];
        let okm = prk.expand(&info, &aead::AES_256_GCM);
        let key = okm.map_err(|_| anyhow!("the storage key"))?;
        Ok(Storage(aead::LessSafeKey::new(key.into())))
    }

    fn open(&self, sealed: &[u8], place: &[&str]) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, rest) = sealed.split_at_checked(aead::NONCE_LEN).context("too short")?;
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("a nonce"))?;
        let aad = aead::Aad::from(format!("authelia:storage:{}", place.join(":")));
        let mut text = Zeroizing::new(rest.to_vec());
        let plain = self.0.open_in_place(nonce, aad, &mut text);
        let len = plain
            .map_err(|_| anyhow!("{} does not open: is it the right key?", place[..2].join(".")))?
            .len();
        text.truncate(len);
        Ok(text)
    }
}

fn base32(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (mut out, mut have, mut bits) = (Zeroizing::new(Vec::new()), 0u32, 0u32);
    for c in text.iter().filter(|c| **c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        have = (have << 5 | u32::from(v)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(have >> bits & 0xff).ok()?);
        }
    }
    Some(out)
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let ways = [
        STANDARD.decode(text),
        STANDARD_NO_PAD.decode(text),
        URL_SAFE.decode(text),
        URL_SAFE_NO_PAD.decode(text),
    ];
    ways.into_iter().find_map(Result::ok)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenFile {
    version: u32,
    tokens: Vec<Token>,
}

/// latchkey's, as it stores them: never the secret.
#[derive(Deserialize)]
struct Token {
    id: String,
    hash: String,
    owner: String,
    name: String,
    hosts: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    lan_only: bool,
    #[serde(default)]
    basic: bool,
    #[serde(default)]
    identity: bool,
    created: i64,
    expires: i64,
    last_used: Option<i64>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Switching {
    version: u32,
    accounts: BTreeMap<String, Choice>,
}

/// latchkey's: what switching to an account asks for. Its own list of keys is not read; keys come from Authelia.
#[derive(Deserialize)]
struct Choice {
    policy: Policy,
    #[serde(default)]
    lan_skip: bool,
    pin_hash: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Policy {
    None,
    Pin,
    Key,
}

pub struct From {
    db: Connection,
    users: Users,
    storage: Storage,
    tokens: Vec<Token>,
    switching: BTreeMap<String, Choice>,
}

/// Never with a line of the file in the error: there are hashes in it.
fn json<T: for<'a> Deserialize<'a>>(p: &Path, text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| anyhow!("{}, line {}: something not understood", p.display(), e.line()))
}

fn first_version(p: &Path, v: u32) -> Result<()> {
    if v != 1 {
        bail!("{} is of version {v}, not 1", p.display());
    }
    Ok(())
}

impl From {
    pub fn open(
        db: &Path,
        users: &Path,
        storage_key: &Path,
        tokens: Option<&Path>,
        switching: Option<&Path>,
    ) -> Result<Self> {
        let read = |p: &Path| std::fs::read_to_string(p).with_context(|| p.display().to_string());
        let db = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        // Never with a line of the file in the error: there are passwords' hashes in it.
        let users = serde_yaml_ng::from_str(&read(users)?).map_err(|e| match e.location() {
            Some(l) => anyhow!("the users file, line {}: something not understood", l.line()),
            None => anyhow!("the users file: something not understood"),
        })?;
        let storage = Storage::new(Zeroizing::new(read(storage_key)?).trim())?;
        let tokens = match tokens {
            None => Vec::new(),
            Some(p) => {
                let f: TokenFile = json(p, &read(p)?)?;
                first_version(p, f.version)?;
                f.tokens
            }
        };
        let switching = match switching {
            None => BTreeMap::new(),
            Some(p) => {
                let f: Switching = json(p, &read(p)?)?;
                first_version(p, f.version)?;
                f.accounts
            }
        };
        Ok(From {
            db,
            users,
            storage,
            tokens,
            switching,
        })
    }

    fn check(&self) -> Result<()> {
        let q = "SELECT version_after FROM migrations ORDER BY id DESC LIMIT 1";
        let version: i64 = self
            .db
            .query_row(q, [], |r| r.get(0))
            .context("not a database of Authelia's")?;
        if version != VERSION {
            bail!("Authelia's database has version {version}; this was only tried with {VERSION}");
        }
        let q = "SELECT value FROM encryption WHERE name = 'check'";
        let sealed: Vec<u8> = self.db.query_row(q, [], |r| r.get(0))?;
        self.storage.open(&sealed, &["encryption", "value", "check"])?;
        let q = "SELECT count(*) FROM user_opaque_identifier WHERE service = 'openid' AND sector_id <> ''";
        if self.db.query_row(q, [], |r| r.get::<_, i64>(0))? > 0 {
            bail!("some apps know people by another id (a sector); porter has one id per person");
        }
        Ok(())
    }

    /// Everything, in the caller's change. What it says is for the owner: names and numbers, no secrets.
    pub fn bring(&self, t: &Transaction, seal: &Seal, domain: &str, now: i64) -> Result<Vec<String>> {
        self.check()?;
        if t.query_row("SELECT count(*) FROM people", [], |r| r.get::<_, i64>(0))? > 0 {
            bail!("there are people in porter already; this only fills an empty one");
        }
        let mut said = Vec::new();
        let mut ids = HashMap::new();
        for (name, u) in &self.users.users {
            let id = self.person(t, name, u, now, &mut said).with_context(|| name.clone())?;
            ids.insert(name.clone(), id);
        }
        let codes = self.codes(t, seal, &ids, now, &mut said)?;
        let keys = self.keys(t, &ids, domain, now, &mut said)?;
        let mut tokens = 0;
        for k in &self.tokens {
            let Some(id) = ids.get(&k.owner) else {
                said.push(format!(
                    "left out: the app token {} of {}, who is not in the users file",
                    k.id, k.owner
                ));
                continue;
            };
            if k.expires <= now {
                continue;
            }
            self.token(t, id, k)
                .with_context(|| format!("the app token {}", k.id))?;
            tokens += 1;
        }
        for (name, c) in &self.switching {
            match ids.get(name) {
                Some(id) => switching(t, name, id, c, &mut said).with_context(|| format!("switching to {name}"))?,
                None => said.push(format!(
                    "left out: what switching to {name} asks for; not in the users file"
                )),
            }
        }
        note(t, now, "", Kind::People, "brought everybody over from Authelia", "")?;
        said.push(format!(
            "{} people, {codes} with app codes, {keys} keys, {tokens} app tokens",
            ids.len()
        ));
        Ok(said)
    }

    fn person(&self, t: &Transaction, name: &str, u: &User, now: i64, said: &mut Vec<String>) -> Result<String> {
        if !people::good_name(name) {
            bail!("a name porter does not take");
        }
        if !u.password.starts_with("$argon2id$") {
            bail!("a password that is not argon2id");
        }
        // Apps know people by this id: with another one they would all be strangers.
        let q = "SELECT identifier FROM user_opaque_identifier WHERE service = 'openid' AND sector_id = '' AND username = ?1";
        let had = store::OptionalExtension::optional(self.db.query_row(q, [name], |r| r.get::<_, String>(0)))?;
        let id = match had {
            Some(id) => id,
            None => store::new_id()?,
        };
        let email = u.email.as_deref().map(str::trim).filter(|e| !e.is_empty());
        if email.is_some_and(|e| !people::good_email(e)) {
            bail!("an email address porter does not take");
        }
        let q = "SELECT count(*) FROM people WHERE email = ?1 AND email_ok = 1";
        let shared = t.query_row(q, [email], |r| r.get::<_, i64>(0))? > 0;
        if shared {
            said.push(format!(
                "{name}: the email is somebody else's too, so it is not confirmed for {name}"
            ));
        }
        let state = if u.disabled {
            people::State::Paused
        } else {
            people::State::Active
        };
        t.execute(
            "INSERT INTO people (id, name, email, email_ok, password, password_at, state, created)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?6)",
            params![id, name, email, email.is_some() && !shared, u.password, now, state],
        )?;
        for g in &u.groups {
            t.execute("INSERT OR IGNORE INTO groups (person, name) VALUES (?1, ?2)", [&id, g])?;
        }
        for (field, value) in u.about(name) {
            let kind = FIELDS.iter().find(|(f, _)| *f == field).map(|(_, k)| *k);
            if kind.is_some_and(|k| good(k, &value)) {
                t.execute("INSERT INTO about VALUES (?1, ?2, ?3)", params![id, field, value])?;
            } else {
                said.push(format!("{name}: left out {field}, which porter would not take"));
            }
        }
        if u.phone_extension.as_ref().is_some_and(|x| !x.is_empty()) {
            said.push(format!("{name}: left out the phone extension"));
        }
        Ok(id)
    }

    fn codes(
        &self,
        t: &Transaction,
        seal: &Seal,
        ids: &HashMap<String, String>,
        now: i64,
        said: &mut Vec<String>,
    ) -> Result<usize> {
        let mut q = self
            .db
            .prepare("SELECT username, algorithm, digits, period, secret FROM totp_configurations")?;
        let all = q.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        let mut n = 0;
        for row in all {
            let (name, algorithm, digits, period, sealed) = row?;
            let Some(id) = ids.get(&name) else {
                said.push(format!("left out: app codes of {name}, who is not in the users file"));
                continue;
            };
            if (&algorithm.to_ascii_uppercase()[..], digits, period) != ("SHA1", 6, 30) {
                bail!("{name}'s app codes are {algorithm}, {digits} digits, {period} s; porter only has SHA1, 6, 30");
            }
            let text = self.storage.open(&sealed, &["totp_configurations", "secret", &name])?;
            let secret = base32(&text)
                .filter(|s| s.len() >= 10)
                .with_context(|| format!("{name}'s app codes"))?;
            let sealed = seal.close(&secret, &signin::code::place(id))?;
            // Authelia remembers used codes only as hashes: every code up to now counts as used.
            let q = "INSERT INTO codes (person, secret, last_step, created) VALUES (?1, ?2, ?3, ?4)";
            t.execute(q, params![id, sealed, now / 30, now])?;
            n += 1;
        }
        Ok(n)
    }

    fn keys(
        &self,
        t: &Transaction,
        ids: &HashMap<String, String>,
        domain: &str,
        now: i64,
        said: &mut Vec<String>,
    ) -> Result<usize> {
        let mut q = self.db.prepare(
            "SELECT c.username, c.rpid, c.description, c.kid, c.public_key, c.sign_count, c.verified, c.backup_eligible,
                    c.backup_state, c.clone_warning, u.userid, CAST(strftime('%s', c.created_at) AS INTEGER),
                    CAST(strftime('%s', c.last_used_at) AS INTEGER)
             FROM webauthn_credentials c LEFT JOIN webauthn_users u ON u.username = c.username AND u.rpid = c.rpid
             ORDER BY c.id",
        )?;
        let mut rows = q.query([])?;
        let mut n = 0;
        while let Some(r) = rows.next()? {
            let (name, rpid, label, kid): (String, String, String, String) =
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
            let copied: bool = r.get(9)?;
            let why = if !ids.contains_key(&name) {
                "its person is not in the users file"
            } else if rpid != domain {
                "it was made for another address"
            } else if copied {
                "Authelia suspected a copy of it"
            } else {
                ""
            };
            let Some(id) = ids.get(&name).filter(|_| why.is_empty()) else {
                said.push(format!("left out: the key {label:?} of {name}: {why}"));
                continue;
            };
            let public = self.storage.open(
                &r.get::<_, Vec<u8>>(4)?,
                &["webauthn_credentials", "public_key", &kid, &rpid],
            )?;
            let handle: Option<String> = r.get(10)?;
            let key = Carried {
                cred_id: base64(&kid).with_context(|| format!("the name of the key {label:?}"))?,
                public: &public,
                counter: r.get(5)?,
                verified: r.get(6)?,
                may_be_copied: r.get(7)?,
                is_copied: r.get(8)?,
                handle: handle.unwrap_or_default().into_bytes(),
                name: &label,
                created: r.get::<_, Option<i64>>(11)?.unwrap_or(now),
                used: r.get(12)?,
            };
            signin::key::carry(t, id, &key).with_context(|| format!("the key {label:?} of {name}"))?;
            n += 1;
        }
        Ok(n)
    }

    fn token(&self, t: &Transaction, person: &str, k: &Token) -> Result<()> {
        let hash = hex::decode(&k.hash)
            .ok()
            .filter(|h| h.len() == 32)
            .context("its hash")?;
        if k.id.len() != 12 || !k.id.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("its id");
        }
        t.execute(
            "INSERT INTO tokens (id, hash, person, name, hosts, paths, read_only, home_only, basic, identity, created, until, used)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                k.id, hash, person, k.name, k.hosts.join("\n").to_ascii_lowercase(), k.paths.join("\n"), k.read_only,
                k.lan_only, k.basic, k.identity, k.created, k.expires, k.last_used
            ],
        )?;
        Ok(())
    }
}

/// Whatever is unclear asks for more, never for less.
fn switching(t: &Transaction, name: &str, id: &str, c: &Choice, said: &mut Vec<String>) -> Result<()> {
    let keys: i64 = t.query_row("SELECT count(*) FROM keys WHERE person = ?1", [id], |r| r.get(0))?;
    if c.policy == Policy::Key && keys == 0 {
        said.push(format!(
            "{name}: switching asks for a key and none came along; they sign in to that account again instead"
        ));
    }
    let pin = c.pin_hash.as_deref().filter(|_| c.policy == Policy::Pin);
    if c.policy == Policy::Pin && !pin.is_some_and(|p| p.starts_with("$argon2id$")) {
        bail!("a PIN that is not argon2id");
    }
    let ask = match c.policy {
        Policy::None => "nothing",
        Policy::Pin => "pin",
        Policy::Key => "key",
    };
    t.execute(
        "INSERT INTO switching (person, ask, pin, not_home) VALUES (?1, ?2, ?3, ?4)",
        params![id, ask, pin, c.lan_skip],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use store::Store;

    const KEY: &str = "invented storage key";
    const ID: &str = "3f2b8c1e-0d4a-4a57-9b1e-1c2d3e4f5a6b";

    fn close(plain: &[u8], place: &[&str]) -> Vec<u8> {
        let nonce = [7u8; 12];
        let mut text = plain.to_vec();
        let aad = aead::Aad::from(format!("authelia:storage:{}", place.join(":")));
        let n = aead::Nonce::assume_unique_for_key(nonce);
        Storage::new(KEY)
            .unwrap()
            .0
            .seal_in_place_append_tag(n, aad, &mut text)
            .unwrap();
        [&nonce[..], &text].concat()
    }

    /// Authelia's tables, as its migrations leave them; only the columns that are read.
    fn authelia() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE migrations (id INTEGER PRIMARY KEY, version_after INTEGER);
             INSERT INTO migrations VALUES (1, 28), (2, 29);
             CREATE TABLE encryption (name TEXT, value BLOB);
             CREATE TABLE user_opaque_identifier (service TEXT, sector_id TEXT, username TEXT, identifier TEXT);
             CREATE TABLE totp_configurations (username TEXT, algorithm TEXT, digits INTEGER, period INTEGER, secret BLOB);
             CREATE TABLE webauthn_users (rpid TEXT, username TEXT, userid TEXT);
             CREATE TABLE webauthn_credentials (id INTEGER PRIMARY KEY, created_at DATETIME, last_used_at DATETIME, rpid TEXT,
               username TEXT, description TEXT, kid TEXT, sign_count INTEGER, clone_warning BOOLEAN, verified BOOLEAN,
               backup_eligible BOOLEAN, backup_state BOOLEAN, public_key BLOB);",
        )
        .unwrap();
        let check = close(b"anything", &["encryption", "value", "check"]);
        db.execute("INSERT INTO encryption VALUES ('check', ?1)", [check])
            .unwrap();
        db.execute(
            "INSERT INTO user_opaque_identifier VALUES ('openid', '', 'ana', ?1)",
            [ID],
        )
        .unwrap();
        // "12345678901234567890", RFC 6238's secret.
        let secret = close(
            b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            &["totp_configurations", "secret", "ana"],
        );
        db.execute(
            "INSERT INTO totp_configurations VALUES ('ana', 'SHA1', 6, 30, ?1)",
            [secret],
        )
        .unwrap();
        db
    }

    fn users(yaml: &str) -> Users {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    fn from(db: Connection) -> From {
        let yaml = r#"
users:
  ana:
    disabled: false
    displayname: "Ana Ñandú"
    password: "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaA"
    email: ana@example.net
    groups: [user, admin]
    birthdate: "1990-02-28"
    website: "http://not-secure.example.org"
    address: {street_address: "Calle 1", locality: "Madrid", postal_code: "28001"}
  bob:
    disabled: true
    displayname: bob
    password: "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaA"
    email: ana@example.net
"#;
        let tokens = r#"[{"id": "0123456789ab", "hash": "HASH", "owner": "ana", "name": "phone", "hosts": ["Files.example.org"],
            "lan_only": true, "created": 1, "expires": 2000000000}, {"id": "0123456789ac", "hash": "HASH", "owner": "gone",
            "name": "x", "hosts": ["a.example.org"], "created": 1, "expires": 2000000000}]"#;
        let switching = r#"{"version": 1, "accounts": {
            "ana": {"policy": "pin", "lan_skip": true, "pin_hash": "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaA", "fails": 2, "locked_until": 5},
            "bob": {"policy": "key", "keys": [{"name": "x", "cred": {}}]}, "gone": {"policy": "none"}}}"#;
        let tokens = tokens.replace("HASH", &hex::encode(store::hash(&"s".repeat(43))));
        From {
            db,
            users: users(yaml),
            storage: Storage::new(KEY).unwrap(),
            tokens: serde_json::from_str(&tokens).unwrap(),
            switching: serde_json::from_str::<Switching>(switching).unwrap().accounts,
        }
    }

    const NOW: i64 = 1_798_100_000;

    #[tokio::test]
    async fn everything_comes_along() {
        let (s, seal) = (Store::memory().unwrap(), Seal::new(&[1; 32]).unwrap());
        let work = |t: &Transaction| {
            let f = from(authelia());
            let said = f.bring(t, &Seal::new(&[1; 32])?, "auth.example.org", NOW)?;
            assert_eq!(said.last().unwrap(), "2 people, 1 with app codes, 0 keys, 1 app tokens");
            assert!(said.iter().any(|s| s.contains("website")) && said.iter().any(|s| s.contains("of gone")));
            assert!(
                f.bring(t, &Seal::new(&[1; 32])?, "auth.example.org", NOW).is_err(),
                "only once"
            );
            let ana = people::get(t, ID)?.unwrap();
            assert_eq!((&ana.name[..], ana.shown(), ana.email_ok), ("ana", "Ana Ñandú", true));
            assert_eq!(ana.groups, ["admin", "user"]);
            assert_eq!(ana.about["address"], "Calle 1\n28001 Madrid");
            let bob = people::all(t)?.into_iter().find(|p| p.name == "bob").unwrap();
            assert_eq!(
                (bob.state, bob.email_ok, bob.shown()),
                (people::State::Paused, false, "bob")
            );
            let mut q = t.prepare("SELECT ask, pin IS NOT NULL, not_home FROM switching ORDER BY ask DESC")?;
            let asks = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?)))?;
            let asks = asks.collect::<Result<Vec<_>, _>>()?;
            assert_eq!(asks, [("pin".into(), true, true), ("key".into(), false, false)]);
            assert!(said.iter().any(|s| s.starts_with("bob: switching asks for a key")));
            let text = format!("lk_0123456789ab_{}", "s".repeat(43));
            let token = tokens::find(t, &text, false, NOW)?.unwrap();
            assert!(token.person == ID && token.limits.home_only && token.limits.hosts == ["files.example.org"]);
            let q = "SELECT secret, last_step FROM codes";
            Ok(t.query_row(q, [], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))?)
        };
        let (sealed, step) = s.change(work).await.unwrap();
        assert_eq!(step, NOW / 30, "a code seen before the move is worth nothing after it");
        assert_eq!(
            &seal.open(&sealed, &signin::code::place(ID)).unwrap()[..],
            b"12345678901234567890"
        );
    }

    #[tokio::test]
    async fn what_it_does_not_know_ends_it() {
        for sql in [
            "INSERT INTO migrations VALUES (3, 30)",
            "UPDATE user_opaque_identifier SET sector_id = 'a.example.org'",
            "UPDATE totp_configurations SET digits = 8",
            "UPDATE totp_configurations SET secret = (SELECT value FROM encryption)",
            "UPDATE encryption SET value = x'00'",
        ] {
            let s = Store::memory().unwrap();
            let work = move |t: &Transaction| {
                let db = authelia();
                db.execute_batch(sql)?;
                from(db).bring(t, &Seal::new(&[1; 32])?, "auth.example.org", NOW)
            };
            assert!(s.change(work).await.is_err(), "{sql}");
            let left = s.change(people::all).await.unwrap();
            assert!(left.is_empty(), "nothing half brought over: {sql}");
        }
        let odd = "users: {ana: {password: x, displayname: x, surprise: 1}}";
        assert!(serde_yaml_ng::from_str::<Users>(odd).is_err());
        let odd = r#"{"version": 1, "accounts": {"ana": {"policy": "finger"}}}"#;
        assert!(
            serde_json::from_str::<Switching>(odd).is_err(),
            "never taken for nothing"
        );
    }

    #[test]
    fn as_written_by_others() {
        for (text, plain) in [("MZXW6YTBOI", &b"foobar"[..]), ("MZXW6===", b"foo"), ("", b"")] {
            assert_eq!(&base32(text.as_bytes()).unwrap()[..], plain);
        }
        assert!(base32(b"m1").is_none());
        assert_eq!(base64("-_8="), base64("+/8"));
    }
}
