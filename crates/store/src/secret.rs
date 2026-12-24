// SPDX-License-Identifier: AGPL-3.0-or-later
//! Secrets: random ones that are only stored as a hash, and the few that must be readable, sealed
//! with a key that is not in the database (docs/SECURITY.md, 27 to 29).

use std::fmt;

use anyhow::{Context, Result, anyhow, bail};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// 256 random bits for a cookie or a link. Printing it with `{:?}` shows nothing.
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new() -> Result<Self> {
        let mut b = Zeroizing::new([0u8; 32]);
        random(b.as_mut())?;
        Ok(Secret(Zeroizing::new(hex::encode(b.as_ref()))))
    }

    /// For the one place it goes: the cookie or the link.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn hash(&self) -> [u8; 32] {
        hash(&self.0)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret")
    }
}

/// Enough for a random secret; never for a password or a short code.
pub fn hash(secret: &str) -> [u8; 32] {
    hash_bytes(secret.as_bytes())
}

pub fn hash_bytes(secret: &[u8]) -> [u8; 32] {
    Sha256::digest(secret).into()
}

/// An id for a person, an invite, …: random, so never used twice.
pub fn new_id() -> Result<String> {
    let mut b = [0u8; 16];
    random(&mut b)?;
    Ok(hex::encode(b))
}

pub fn random(b: &mut [u8]) -> Result<()> {
    getrandom::getrandom(b).map_err(|e| anyhow!("no randomness: {e}"))
}

/// Seals what must be read again. `place` (table, column, whose) is part of it, so a sealed value
/// moved to somebody else's row does not open.
pub struct Seal(XChaCha20Poly1305);

const NONCE: usize = 24;

impl Seal {
    pub fn new(key: &[u8]) -> Result<Self> {
        if key.len() != 32 {
            bail!("the sealing key must be 32 bytes");
        }
        let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("sealing key"))?;
        Ok(Seal(cipher))
    }

    pub fn close(&self, plain: &[u8], place: &str) -> Result<Vec<u8>> {
        let mut out = vec![0u8; NONCE];
        random(&mut out)?;
        let p = Payload {
            msg: plain,
            aad: place.as_bytes(),
        };
        let sealed = self.0.encrypt(XNonce::from_slice(&out), p);
        out.extend(sealed.map_err(|_| anyhow!("sealing"))?);
        Ok(out)
    }

    pub fn open(&self, sealed: &[u8], place: &str) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, msg) = sealed.split_at_checked(NONCE).context("too short")?;
        let aad = place.as_bytes();
        let plain = self.0.decrypt(XNonce::from_slice(nonce), Payload { msg, aad });
        // Never which part was wrong, or for whom.
        Ok(Zeroizing::new(plain.map_err(|_| {
            anyhow!("a sealed value does not open: wrong key or changed")
        })?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_for_one_place() {
        let s = Seal::new(&[7; 32]).unwrap();
        let c = s.close(b"secret", "codes:secret:ana").unwrap();
        assert_ne!(c, s.close(b"secret", "codes:secret:ana").unwrap());
        assert_eq!(&s.open(&c, "codes:secret:ana").unwrap()[..], b"secret");
        assert!(s.open(&c, "codes:secret:bob").is_err());
        assert!(Seal::new(&[8; 32]).unwrap().open(&c, "codes:secret:ana").is_err());
        let mut bad = c.clone();
        bad[30] ^= 1;
        assert!(s.open(&bad, "codes:secret:ana").is_err() && s.open(&[1; 9], "").is_err());
        assert!(Seal::new(&[7; 31]).is_err());
    }

    #[test]
    fn a_secret_is_long_and_silent() {
        let (a, b) = (Secret::new().unwrap(), Secret::new().unwrap());
        assert!(a.expose().len() == 64 && a.expose() != b.expose());
        assert_eq!(format!("{a:?}"), "Secret");
        assert_eq!(a.hash(), hash(a.expose()));
    }
}
