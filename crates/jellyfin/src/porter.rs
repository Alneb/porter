// SPDX-License-Identifier: AGPL-3.0-or-later
//! Asking `porter serve`. The gate never sees its database.

use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use axum::http::{HeaderMap, HeaderName, Method, StatusCode};
use inside::{Accounts, AskPassword, KEY, NewDevice, PASS, Pass, Person, open_pass};
use serde::{Deserialize, Serialize};

use crate::call::Neighbour;

/// What porter calls it, in its pages and mails.
pub const APP: &str = "Jellyfin";

pub struct Porter {
    at: Neighbour,
    key: String,
}

impl Porter {
    pub fn new(url: &str, key_file: &Path) -> Result<Self> {
        Ok(Porter {
            at: Neighbour::new("porter_url", url)?,
            key: inside::key(key_file)?,
        })
    }

    async fn ask<T: for<'a> Deserialize<'a>>(&self, what: &str, q: &impl Serialize) -> Result<T> {
        let path = format!("/inside/{what}");
        let key = [(HeaderName::from_static(KEY), &self.key[..])];
        let body = serde_json::to_string(q)?;
        let (status, answer) = self.at.send(Method::POST, &path, &key, Some(body)).await?;
        if status != StatusCode::OK {
            bail!("porter answered {path} with {status}");
        }
        serde_json::from_slice(&answer).with_context(|| format!("porter's answer to {path}"))
    }

    /// `accounts`: also tells porter which are free.
    pub async fn all(&self, accounts: Option<&Accounts>) -> Result<Vec<Person>> {
        self.ask("people", &accounts).await
    }

    pub async fn person(&self, name: &str) -> Result<Option<Person>> {
        Ok(self.all(None).await?.into_iter().find(|p| p.name == name))
    }

    /// Porter counts wrong ones per address and per account; past its limits the answer is no. Says
    /// nothing about being paused.
    pub async fn check(&self, name: &str, password: &str, ip: IpAddr) -> Result<bool> {
        let q = AskPassword {
            name: name.into(),
            password: password.to_string().into(),
            ip,
        };
        self.ask("password", &q).await
    }

    pub async fn new_device(&self, name: &str, ip: IpAddr) -> Result<()> {
        self.ask(
            "new-device",
            &NewDevice {
                app: APP.into(),
                name: name.into(),
                ip,
            },
        )
        .await
    }

    /// The visitor nginx brings, if porter let them in.
    pub fn visitor(&self, h: &HeaderMap, host: &str, now: i64) -> Option<Pass> {
        let mut all = h.get_all(PASS).iter();
        let pass = all.next()?.to_str().ok()?;
        all.next().is_none().then(|| open_pass(&self.key, host, pass, now))?
    }
}
