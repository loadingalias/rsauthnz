//! The check of the proof that a person saved, with no trust in the page of its site.

use core::fmt;

use http::{Request, StatusCode};
use rsauthnz::limits::Limits;
use rsauthnz::receipt::Verifier;
use rsauthnz_http::routes::proof_json;
use rsauthnz_rsnetwork::fetch::Egress;

use crate::host::{Failure, fetch};

/// What the last proof in the text `file` says ([`proof_json`]), which the site at the address `site` signed. `keys` is the
/// answer of the route `/audit/keys` of that site. With `None`, the site gives it, and `problems` gets the cause of a
/// failed connection.
///
/// # Errors
///
/// A site that gives no keys, and the refusal of the proof.
pub async fn check(
    site: &str,
    file: &str,
    keys: Option<Vec<u8>>,
    problems: impl Fn(fmt::Arguments<'_>) + Send + Sync + 'static,
) -> Result<Vec<u8>, Failure> {
    let site = site.trim_end_matches('/');
    let keys = match keys {
        Some(keys) => keys,
        None => {
            let mut fetch = fetch(problems)?;
            // The caller names this address, also one in their network. No address in the file selects a request.
            fetch.egress = Egress::Any;
            let request = Request::get(format!("{site}/audit/keys")).body(Vec::new())?;
            let answer = fetch.call(request).await.ok();
            let answer = answer.filter(|answer| answer.status() == StatusCode::OK);
            answer
                .ok_or_else(|| format!("{site} gives no keys at /audit/keys"))?
                .into_body()
        }
    };
    let proof = Verifier::new(site, &keys, Limits::default())?.proof(file)?;
    Ok(proof_json(&proof))
}
