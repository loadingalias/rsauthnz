//! The receipts of the site for its auditors ([`Builder::receipts`](rsauthnz::auth::Builder::receipts)).
//!
//! An auditor gives its secret as a bearer token, and checks each answer with a
//! [`Verifier`](rsauthnz::receipt::Verifier). A refusal has a status and no body:
//!
//! | Status | Cause |
//! | --- | --- |
//! | `204` with `Retry-After` | No checkpoint covers the record yet. The time is the interval of the checkpoints |
//! | `400` | A query with no valid form |
//! | `401` with `WWW-Authenticate: Bearer` | No secret of an auditor |
//! | `404` | No log of receipts, or no record of the commit |
//! | `500` | A record of the store has another form, or changed after its append |

use http::header::{HeaderValue, RETRY_AFTER};
use http::{Request, StatusCode};
use rsauthnz::auth;
use rsauthnz::receipt::Error;
use rsauthnz::store::{Journal, Store};

use super::{Answer, Routes, parameter, status};
use crate::bridge::bearer_token;
use crate::response::cbor;

/// The first part of the path of each route of an auditor.
pub(super) const AUDIT: &str = "/audit/";

const RECEIPT: &str = "/audit/receipt";
const CHECKPOINT: &str = "/audit/checkpoint";
const KEYS: &str = "/audit/keys";

impl<S: Store + Journal + Clone> Routes<S> {
    /// The answer to the `GET` request `request` of an auditor, or of any client for the keys.
    pub(super) async fn audit<B>(&self, request: &Request<B>) -> Answer {
        let (path, commit) = (request.uri().path(), parameter(request.uri(), "txn="));
        if path != KEYS {
            let secret = bearer_token(request).unwrap_or_default();
            match self.auth.auditor(secret.as_bytes()) {
                Some(true) => {}
                Some(false) => return Ok(status(StatusCode::UNAUTHORIZED)),
                None => return Ok(status(StatusCode::NOT_FOUND)),
            }
        }
        // The number of records of the last checkpoint of the auditor.
        let Ok(size) = parameter(request.uri(), "size=").map(str::parse).transpose() else {
            return Ok(status(StatusCode::BAD_REQUEST));
        };
        let served = match (path, commit) {
            (KEYS, _) => self.auth.receipt_keys().await,
            (CHECKPOINT, _) => self.auth.checkpoint(size).await,
            (RECEIPT, Some(commit)) => self.auth.receipt(commit, size).await,
            (RECEIPT, None) => return Ok(status(StatusCode::BAD_REQUEST)),
            _ => return Ok(status(StatusCode::NOT_FOUND)),
        };
        Ok(match served {
            Ok(body) => cbor(body),
            Err(auth::Error::Receipt(Error::Early)) => {
                let mut response = status(StatusCode::NO_CONTENT);
                let interval = self.auth.checkpoint_interval().unwrap_or_default();
                let seconds = HeaderValue::from(interval.as_secs().max(1));
                response.headers_mut().insert(RETRY_AFTER, seconds);
                response
            }
            Err(auth::Error::Receipt(Error::Off | Error::Unknown)) => status(StatusCode::NOT_FOUND),
            Err(auth::Error::Receipt(Error::Record)) => status(StatusCode::INTERNAL_SERVER_ERROR),
            Err(error) => return Err(error.into()),
        })
    }
}
