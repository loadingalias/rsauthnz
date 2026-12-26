//! The signature of an agent for a request to another site.

use alloc::string::String;
use core::fmt;
use core::time::Duration;

use super::{Error, SIGNATURE, SIGNATURE_INPUT, base64, derived, times};
use crate::crypto::Algorithm;
use crate::custody::Handle;
use crate::jose;
use crate::limits::SignatureBudget;
use crate::time::Reading;

/// The signature of an agent for a request to another site, which recognizes the agent with it. The profile is
/// [Web Bot Auth, draft 01], with Ed25519, the algorithm that its verifiers have. This classical key never proves the
/// agent to its own site.
///
/// The signature covers `@method`, `@authority`, `@path`, and the address in `Signature-Agent`. It covers no query and
/// no body.
///
/// [Web Bot Auth, draft 01]: https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-01
pub struct WebDraft<'a> {
    key: &'a Handle,
    base: String,
    address: String,
    input: String,
}

impl<'a> WebDraft<'a> {
    /// The draft of the signature by `key` of the request `[method, authority, path]`. `address` is the `https` address
    /// at which the site of the agent serves its key ([`Agents::web_keys`](crate::agent::Agents::web_keys)). The
    /// signature has `created` at the whole seconds of `now.estimate()`, and `expires` `lifetime` later.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] if `key` is not an Ed25519 key. [`Error::Window`] as for [`Draft::new`](super::Draft::new).
    /// [`Error::Value`] for a part of the request that is not visible ASCII, or an `address` that is not an `https`
    /// address.
    pub fn new(
        key: &'a Handle,
        address: &str,
        [method, authority, path]: [&str; 3],
        lifetime: Duration,
        now: Reading,
    ) -> Result<Self, Error> {
        (key.algorithm() == Algorithm::Ed25519).ok_or(Error::Signature)?;
        let kid = jose::kid(key).ok_or(Error::Signature)?;
        let (created, expires) = times(lifetime, now)?;
        // RFC 9421 section 2.2.3: the authority is in lower case, with no default port.
        let authority = authority.to_ascii_lowercase();
        let authority = authority.trim_suffix(":443");
        for value in [method, authority, path, address] {
            derived(value.as_bytes())?;
        }
        (address.starts_with("https://") && !address.contains(['"', '\\'])).ok_or(Error::Value)?;
        let input = format!(
            r#"("@method" "@authority" "@path" "signature-agent";key="agent");created={created};expires={expires};keyid="{kid}";tag="web-bot-auth""#
        );
        let base = format!(
            "\"@method\": {method}\n\"@authority\": {authority}\n\"@path\": {path}\n\
             \"signature-agent\";key=\"agent\": \"{address}\"\n\"@signature-params\": {input}"
        );
        Ok(Self {
            key,
            base,
            address: format!(r#"agent="{address}""#),
            input: format!("agent={input}"),
        })
    }

    /// The signature base: the bytes that custody signs with the key.
    #[must_use]
    pub const fn to_be_signed(&self) -> &[u8] {
        self.base.as_bytes()
    }

    /// Verifies `signature`, the signature of custody over [`Self::to_be_signed`], and gives the three fields of the
    /// request: each name and its value. The check charges `budget`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify).
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] if the signature does not verify with the key. [`Error::Limit`] if the check costs more than
    /// `budget` has.
    pub fn finish(self, signature: &[u8], budget: &mut SignatureBudget) -> Result<[(&'static str, String); 3], Error> {
        let verified = self.key.verify(self.base.as_bytes(), signature, budget);
        verified.map_err(Error::Limit)?.ok_or(Error::Signature)?;
        Ok([
            ("signature-agent", self.address),
            (SIGNATURE_INPUT, self.input),
            (SIGNATURE, format!("agent=:{}:", base64(signature))),
        ])
    }
}

// The base holds the path, which can hold a secret. Thus the output shows its length.
impl fmt::Debug for WebDraft<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDraft")
            .field("base_len", &self.base.len())
            .field("input", &self.input)
            .finish_non_exhaustive()
    }
}
