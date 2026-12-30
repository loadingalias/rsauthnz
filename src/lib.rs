//! Authentication and authorization. This crate is in development, and its API can change in each release.
//!
//! [`auth::Auth`] is the short path: one value serves the passkey sign-up and sign-in and the sessions of a site, and
//! `rsauthnz-http` serves its routes. Each other module is the explicit path on the same mechanisms.

extern crate alloc;

pub mod account;
pub mod agent;
pub mod approval;
pub mod auth;
pub mod authz;
pub mod bridge;
pub mod cbor;
mod clear;
pub mod cli;
pub mod client;
pub mod cose;
pub mod credential;
pub mod crypto;
pub mod custody;
pub mod event;
pub mod evidence;
pub mod export;
mod form;
pub mod grant;
pub mod httpsig;
pub mod id;
pub mod jose;
pub mod limits;
pub mod local;
pub mod oidc;
pub mod passkey;
pub mod random;
pub mod receipt;
pub mod recovery;
pub mod retire;
mod seal;
pub mod session;
pub mod session_binding;
pub mod sigstore;
pub mod store;
pub mod text;
pub mod transition;
pub mod trust;
pub mod workload;
pub mod x509;

/// Physical time: the reading of the family's shared types, which evidence times, expiry, and
/// retention use. A reading has an estimate, an uncertainty bound or "unknown", and its source.
pub mod time {
    pub use rstypes::time::{Reading, ReadingSource, TimeError};
}
