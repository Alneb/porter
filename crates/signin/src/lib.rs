// SPDX-License-Identifier: AGPL-3.0-or-later
//! Proving who one is: passwords, codes from an app, sessions, and the limits on guessing.
//! The numbers in the comments are the rules of docs/SECURITY.md.

pub mod code;
pub mod key;
pub mod link;
pub mod mailed;
pub mod password;
pub mod session;
pub mod touch;
pub mod tries;
