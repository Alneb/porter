// SPDX-License-Identifier: AGPL-3.0-or-later
//! Headers of the helpers' own pages.

use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use maud::Markup;

/// `no-store`: a page may show a code.
pub fn respond(markup: Markup) -> Response {
    let mut r = markup.into_response();
    for (k, v) in [
        (
            "content-security-policy",
            "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; \
             frame-ancestors 'none'; base-uri 'none'",
        ),
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        // Not no-referrer: with that, browsers send `Origin: null` with our own forms.
        ("referrer-policy", "same-origin"),
        ("x-frame-options", "DENY"),
    ] {
        r.headers_mut().insert(k, HeaderValue::from_static(v));
    }
    r
}

pub fn asset(content_type: &'static str, body: &'static str) -> Response {
    let h = [
        (header::CONTENT_TYPE, content_type),
        (header::CACHE_CONTROL, "public, max-age=300"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    (h, body).into_response()
}
