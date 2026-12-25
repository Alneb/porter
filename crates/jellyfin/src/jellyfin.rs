// SPDX-License-Identifier: AGPL-3.0-or-later
//! The few calls the gate makes to Jellyfin itself.

use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use hyper::header::{self, HeaderName};
use hyper::{Method, StatusCode};
use serde::Deserialize;

use crate::call::Neighbour;
use crate::creds::Device;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct User {
    pub id: String,
    pub name: String,
    pub policy: Policy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Policy {
    pub is_administrator: bool,
    pub is_disabled: bool,
}

/// Jellyfin's login answer: the parts the gate reads, and the whole for the app.
#[derive(Debug, Clone)]
pub struct Login {
    pub user: User,
    pub token: String,
    pub server_id: String,
    pub body: Bytes,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LoginParts {
    user: User,
    access_token: String,
    server_id: String,
}

pub struct Jellyfin {
    at: Neighbour,
    key: String,
}

impl Jellyfin {
    pub fn new(base: &str, key: &str) -> Result<Self> {
        let key = key.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric()) {
            bail!("the Jellyfin API key file is empty or malformed");
        }
        Ok(Self {
            at: Neighbour::new("jellyfin_url", base)?,
            key: key.into(),
        })
    }

    fn key(&self) -> String {
        format!("MediaBrowser Token=\"{}\"", self.key)
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        auth: &str,
        ip: Option<IpAddr>,
        body: Option<serde_json::Value>,
    ) -> Result<(StatusCode, Bytes)> {
        let ip = ip.map(|ip| ip.to_string());
        let mut headers = vec![(header::AUTHORIZATION, auth)];
        if let Some(ip) = &ip {
            headers.push((HeaderName::from_static("x-forwarded-for"), ip));
        }
        self.at.send(method, path, &headers, body.map(|b| b.to_string())).await
    }

    /// `None`: Jellyfin refused.
    fn login((status, body): (StatusCode, Bytes)) -> Result<Option<Login>> {
        if status.is_client_error() {
            return Ok(None);
        }
        if status != StatusCode::OK {
            bail!("Jellyfin's sign-in answered {status}");
        }
        let p: LoginParts = serde_json::from_slice(&body).context("Jellyfin's login answer")?;
        Ok(Some(Login {
            user: p.user,
            token: p.access_token,
            server_id: p.server_id,
            body,
        }))
    }

    pub async fn by_password(&self, name: &str, pw: &str, d: &Device, ip: IpAddr) -> Result<Option<Login>> {
        let body = serde_json::json!({ "Username": name, "Pw": pw });
        let path = "/Users/AuthenticateByName";
        Self::login(self.call(Method::POST, path, &d.header(), Some(ip), Some(body)).await?)
    }

    pub async fn by_quick_connect(&self, secret: &str, d: &Device, ip: IpAddr) -> Result<Option<Login>> {
        let body = serde_json::json!({ "Secret": secret });
        let path = "/Users/AuthenticateWithQuickConnect";
        Self::login(self.call(Method::POST, path, &d.header(), Some(ip), Some(body)).await?)
    }

    /// Sign `user` in on device `d` without a password: a Quick Connect request made and
    /// approved here. The caller has checked who is asking.
    pub async fn issue(&self, user: &User, d: &Device, ip: IpAddr) -> Result<Login> {
        // Jellyfin hands a disabled person a token (docs/JELLYFIN.md).
        if user.policy.is_disabled {
            bail!("{} is disabled in Jellyfin", user.name);
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Pending {
            code: String,
            secret: String,
        }
        let (s, b) = self.quick_start(d, ip).await?;
        if s != StatusCode::OK {
            bail!("Quick Connect answered {s}: is it enabled in Jellyfin?");
        }
        let p: Pending = serde_json::from_slice(&b).context("Quick Connect's answer")?;
        if !p.code.bytes().all(|b| b.is_ascii_digit()) || !plain_id(&user.id) {
            bail!("unexpected Quick Connect code or user id");
        }
        let path = format!("/QuickConnect/Authorize?code={}&userId={}", p.code, user.id);
        let (s, _) = self.call(Method::POST, &path, &self.key(), None, None).await?;
        if s != StatusCode::OK {
            bail!("approving the sign-in answered {s}: is the API key valid?");
        }
        self.by_quick_connect(&p.secret, d, ip)
            .await?
            .context("Jellyfin refused the approved sign-in")
    }

    /// What anybody may ask, without the key.
    pub async fn public(&self, path: &str) -> Result<(StatusCode, Bytes)> {
        self.at.send(Method::GET, path, &[], None).await
    }

    pub async fn quick_start(&self, d: &Device, ip: IpAddr) -> Result<(StatusCode, Bytes)> {
        self.call(Method::POST, "/QuickConnect/Initiate", &d.header(), Some(ip), None)
            .await
    }

    /// `secret`: letters and digits only, the caller has checked.
    pub async fn quick_state(&self, secret: &str, d: &Device, ip: IpAddr) -> Result<(StatusCode, Bytes)> {
        let path = format!("/QuickConnect/Connect?secret={secret}");
        self.call(Method::GET, &path, &d.header(), Some(ip), None).await
    }

    pub async fn users(&self) -> Result<Vec<User>> {
        let (s, b) = self.call(Method::GET, "/Users", &self.key(), None, None).await?;
        if s != StatusCode::OK {
            bail!("listing users answered {s}: is the API key valid?");
        }
        let all: Vec<User> = serde_json::from_slice(&b).context("Jellyfin's user list")?;
        if all.is_empty() {
            // It always has its administrator: from this nobody may conclude that an account is gone.
            bail!("Jellyfin says that it has no users at all");
        }
        Ok(all)
    }

    pub async fn user_named(&self, name: &str) -> Result<Option<User>> {
        let want = name.to_lowercase();
        let all = self.users().await?;
        Ok(all.into_iter().find(|u| u.name.to_lowercase() == want))
    }

    /// Libraries by name, with their ids.
    pub async fn libraries(&self) -> Result<Vec<(String, String)>> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Folder {
            name: String,
            item_id: String,
        }
        let b = self.admin(Method::GET, "/Library/VirtualFolders", None).await?;
        let all: Vec<Folder> = serde_json::from_slice(&b).context("Jellyfin's libraries")?;
        Ok(all.into_iter().map(|f| (f.name, f.item_id)).collect())
    }

    pub async fn create_user(&self, name: &str, password: &str) -> Result<User> {
        let body = serde_json::json!({ "Name": name, "Password": password });
        let b = self.admin(Method::POST, "/Users/New", Some(body)).await?;
        serde_json::from_slice(&b).context("Jellyfin's new user")
    }

    pub async fn delete_user(&self, id: &str) -> Result<()> {
        let path = user_path(id)?;
        self.admin(Method::DELETE, &path, None).await.map(|_| ())
    }

    /// Jellyfin only takes a whole policy: read, changed, sent back.
    pub async fn change_policy(
        &self,
        id: &str,
        change: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) -> Result<()> {
        let path = user_path(id)?;
        let b = self.admin(Method::GET, &path, None).await?;
        let mut u: serde_json::Value = serde_json::from_slice(&b).context("Jellyfin's user")?;
        let mut policy = u["Policy"]
            .as_object_mut()
            .map(std::mem::take)
            .context("a user without a policy")?;
        change(&mut policy);
        let path = format!("{path}/Policy");
        self.admin(Method::POST, &path, Some(policy.into())).await.map(|_| ())
    }

    async fn admin(&self, method: Method, path: &str, body: Option<serde_json::Value>) -> Result<Bytes> {
        let what = format!("{method} {path}");
        let (s, b) = self.call(method, path, &self.key(), None, body).await?;
        if !s.is_success() {
            bail!("Jellyfin answered {what} with {s}");
        }
        Ok(b)
    }

    /// Whose token is this? `None` when Jellyfin does not accept it as a person's.
    pub async fn owner(&self, token: &str) -> Result<Option<User>> {
        if !plain_id(token) {
            return Ok(None);
        }
        let auth = format!("MediaBrowser Token=\"{token}\"");
        let (s, b) = self.call(Method::GET, "/Users/Me", &auth, None, None).await?;
        match s {
            StatusCode::OK => Ok(Some(serde_json::from_slice(&b).context("Jellyfin's user")?)),
            // 400: an API key, which is nobody.
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED => Ok(None),
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
                bail!("checking a token answered {s}")
            }
            s => Err(Odd(s).into()),
        }
    }

    pub async fn end(&self, token: &str) -> Result<()> {
        let auth = format!("MediaBrowser Token=\"{token}\"");
        let (s, _) = self.call(Method::POST, "/Sessions/Logout", &auth, None, None).await?;
        if !s.is_success() {
            bail!("ending a session answered {s}");
        }
        Ok(())
    }
}

fn user_path(id: &str) -> Result<String> {
    if !plain_id(id) {
        bail!("not a Jellyfin id");
    }
    Ok(format!("/Users/{id}"))
}

/// Jellyfin is there but answered one token strangely: says nothing about the others.
#[derive(Debug)]
pub struct Odd(StatusCode);

impl std::fmt::Display for Odd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "checking a token answered {}", self.0)
    }
}

impl std::error::Error for Odd {}

/// Jellyfin's ids and tokens are hex, with or without dashes.
fn plain_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}
