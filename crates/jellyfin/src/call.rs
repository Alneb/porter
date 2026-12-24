// SPDX-License-Identifier: AGPL-3.0-or-later
//! Small HTTP calls to a neighbour on an internal network: plain HTTP, JSON, a time and a
//! size limit.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{self, HeaderName};
use hyper::{Method, Request, StatusCode, Uri};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;

const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ANSWER: usize = 8 << 20;

pub struct Neighbour {
    base: String,
    client: Client<HttpConnector, Full<Bytes>>,
}

impl Neighbour {
    /// `what` names the setting in errors.
    pub fn new(what: &str, base: &str) -> Result<Self> {
        let base = base.trim_end_matches('/');
        let uri: Uri = base.parse().with_context(|| format!("{what} is not a URL"))?;
        if uri.scheme_str() != Some("http") || uri.host().is_none() {
            bail!("{what} must be http://host[:port] on an internal network, got {base}");
        }
        let mut c = HttpConnector::new();
        c.set_connect_timeout(Some(Duration::from_secs(5)));
        Ok(Self {
            base: base.into(),
            client: Client::builder(TokioExecutor::new()).build(c),
        })
    }

    /// `body`: JSON, if the headers say nothing else.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(HeaderName, &str)],
        body: Option<String>,
    ) -> Result<(StatusCode, Bytes)> {
        let mut req = Request::builder().method(method).uri(format!("{}{path}", self.base));
        for (k, v) in headers {
            req = req.header(k, *v);
        }
        if body.is_some() && !headers.iter().any(|(k, _)| k == header::CONTENT_TYPE) {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        let req = req.body(Full::new(Bytes::from(body.unwrap_or_default())))?;
        let answer = async {
            let r = self.client.request(req).await;
            let r = r.with_context(|| format!("{} is unreachable", self.base))?;
            let status = r.status();
            let b = Limited::new(r.into_body(), MAX_ANSWER).collect().await;
            let b = b.map_err(|e| anyhow::anyhow!("reading {}'s answer: {e}", self.base))?;
            Ok((status, b.to_bytes()))
        };
        tokio::time::timeout(TIMEOUT, answer)
            .await
            .with_context(|| format!("{} did not answer in time", self.base))?
    }
}
