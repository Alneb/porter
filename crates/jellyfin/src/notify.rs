// SPDX-License-Identifier: AGPL-3.0-or-later
//! Optional notices to an apprise API (`POST <url>` with `{"title", "body"}`).
//!
//! A notice must never hold up or fail the request that caused it, so `send` only logs errors. Plain HTTP to an internal service, like porter.

use std::sync::Arc;

use anyhow::{Result, bail};
use hyper::Method;

use crate::call::Neighbour;

#[derive(Clone)]
pub struct Notifier(Arc<Neighbour>);

impl Notifier {
    pub fn new(url: &str) -> Result<Self> {
        Ok(Notifier(Arc::new(Neighbour::new("notify_url", url)?)))
    }

    /// Sent in the background: the caller does not wait.
    pub fn send(&self, title: &str, body: &str) {
        let (me, title, body) = (self.clone(), title.to_string(), body.to_string());
        tokio::spawn(async move {
            if let Err(e) = me.deliver(&title, &body).await {
                tracing::error!("a notice was not sent: {e:#}");
            }
        });
    }

    pub async fn deliver(&self, title: &str, body: &str) -> Result<()> {
        let body = serde_json::json!({ "title": title, "body": body }).to_string();
        let (status, _) = self.0.send(Method::POST, "", &[], Some(body)).await?;
        if !status.is_success() {
            bail!("the notifier answered {status}");
        }
        Ok(())
    }
}
