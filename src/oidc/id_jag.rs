//! The identity assertion JWT authorization grant, ID-JAG ([draft-ietf-oauth-identity-assertion-authz-grant-06]): a
//! JWT that a trusted identity provider signs for the bearer bridge, so that a client of an enterprise gets a token with
//! no redirect. This module checks the JWT. The bridge decides the grant ([`crate::bridge::Bridge::assert`]).
//!
//! [draft-ietf-oauth-identity-assertion-authz-grant-06]: https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/06/

use alloc::boxed::Box;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscodec::json::{self, Profile::IJson, Slot};

use super::{CLAIMS, CLOCK_SKEW_MAX, CONFIG_BYTES_MAX, Error, Issuer, SLOTS, Token, check_subject, text, verify};
use crate::crypto;
use crate::jose;
use crate::time::Reading;

/// The longest time from the `iat` of an ID-JAG to its `exp`. Its replay record lives as long, so this bound also
/// bounds the life of that record.
pub const ID_JAG_LIFETIME_MAX: Duration = Duration::from_secs(300);

/// The `typ` of an ID-JAG (section 3.1).
const TYPE: &str = "oauth-id-jag+jwt";

/// The domain of the digest of the `jti` of an ID-JAG.
const JTI_FORM: &[u8] = b"rsauthnz.oidc.id-jag.1\0";

/// A checked ID-JAG ([`Issuer::verify_id_jag`]): its issuer, its subject at that issuer, the client and the resource
/// that it names, its scope, the DPoP key that binds it, its lifetime, and the digest of its `jti`. It holds no byte of
/// the token.
#[derive(Clone, PartialEq, Eq)]
pub struct IdJag {
    pub(crate) issuer: Box<str>,
    pub(crate) subject: Box<str>,
    pub(crate) client: Box<str>,
    pub(crate) resource: Box<str>,
    pub(crate) scope: Option<Box<str>>,
    pub(crate) jkt: Option<[u8; 32]>,
    pub(crate) jti: [u8; 32],
    pub(crate) issued: Duration,
    pub(crate) end: Duration,
}

impl IdJag {
    /// The identifier of the issuer, as the configuration names it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The `client_id` that the identity provider names: the client of the bridge.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn client(&self) -> &str {
        &self.client
    }

    /// The resource (RFC 8707) that the identity provider names.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn resource(&self) -> &str {
        &self.resource
    }
}

impl fmt::Debug for IdJag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdJag")
            .field("issuer", &self.issuer)
            .field("client", &self.client)
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

impl Issuer {
    /// Checks the ID-JAG `token` of this issuer for the bridge with the issuer URI `audience` at `now` (section 4.4.1):
    /// its `typ` is `oauth-id-jag+jwt`, a key of the issuer signs it with an algorithm of its list, its `iss` is the
    /// issuer, and its `aud` is `audience` alone. It has a `sub`, a `client_id`, a `jti`, and one `resource`. Its `iat`
    /// is at most [`CLOCK_SKEW_MAX`] after the earliest time of `now`, its `exp` is later than `now` and at most
    /// [`ID_JAG_LIFETIME_MAX`] after its `iat`. An issuer of one tenant of shared discovery needs that tenant in
    /// `tenant`. A `cnf` names the thumbprint of a DPoP key (`jkt`, RFC 9449). The result alone grants nothing.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). At most [`jose::TOKEN_BYTES_MAX`] bytes and one JWT.
    ///
    /// # Errors
    ///
    /// [`Error::IdJag`] for a token that refuses, with its cause. [`Error::UnknownKey`] if no key of the fetched key
    /// set verifies it: refresh the key set and check again. [`Error::Trust`] if the metadata or the key set of the
    /// issuer is missing or stale, and [`Error::Time`] for a reading with no bound.
    pub fn verify_id_jag(&self, token: &str, audience: &str, now: Reading) -> Result<IdJag, Error> {
        let claims_error = Error::IdJag(jose::Error::Claims);
        let jwt = verify(self, token, Token::IdJag(audience), now).map_err(|error| match error {
            Error::IdToken(cause) => Error::IdJag(cause),
            other => other,
        })?;
        let typ = jwt.jws().typ().map(str::to_ascii_lowercase);
        let typ = typ
            .as_deref()
            .map(|typ| typ.strip_prefix("application/").unwrap_or(typ));
        (typ == Some(TYPE)).ok_or(Error::IdJag(jose::Error::Type))?;
        let claims = jwt.claims();
        (claims.aud.len() == 1).ok_or(Error::IdJag(jose::Error::Audience))?;
        let subject = claims.sub.as_deref().ok_or(claims_error)?;
        check_subject(subject).map_err(|_| claims_error)?;
        let bounded = |value: &&str| (1..=CONFIG_BYTES_MAX).contains(&value.len());
        let client = claims.client_id.as_deref().filter(bounded).ok_or(claims_error)?;
        let jti = claims.jti.as_deref().filter(bounded).ok_or(claims_error)?;
        let issued = Duration::from_secs(claims.iat.ok_or(claims_error)?);
        let end = Duration::from_secs(claims.exp.ok_or(claims_error)?);
        let earliest = now.earliest().map_err(Error::Time)?;
        let life_valid = issued <= earliest.saturating_add(CLOCK_SKEW_MAX)
            && issued < end
            && end.saturating_sub(issued) <= ID_JAG_LIFETIME_MAX;
        life_valid.ok_or(claims_error)?;
        let extra = Extra::parse(jwt.jws().payload()).ok_or(claims_error)?;
        if let Some(tenant) = &self.tenant {
            (extra.tenant.as_ref() == Some(tenant)).ok_or(Error::IdJag(jose::Error::Issuer))?;
        }
        Ok(IdJag {
            issuer: self.id.clone(),
            subject: subject.into(),
            client: client.into(),
            resource: extra.resource.ok_or(claims_error)?,
            scope: claims.scope.clone(),
            jkt: extra.jkt,
            jti: crypto::sha256_parts(&[JTI_FORM, self.id.as_bytes(), &[0], jti.as_bytes()]),
            issued,
            end,
        })
    }
}

/// The `iss` of the ID-JAG `token` before a check of its signature, or `None`. It only selects the issuer whose check
/// follows ([`Issuer::verify_id_jag`]), so a token costs one signature check at most.
pub(crate) fn named_issuer(token: &str) -> Option<Box<str>> {
    jose::unverified(token)?.iss
}

/// The claims of an ID-JAG that [`jose::Claims`] does not read.
#[derive(Default)]
struct Extra {
    tenant: Option<Box<str>>,
    resource: Option<Box<str>>,
    jkt: Option<[u8; 32]>,
}

impl Extra {
    /// Reads the claims of the verified payload `payload`, or `None` if `resource` names more than one resource, or
    /// `cnf` has no `jkt` of 43 base64url characters.
    fn parse(payload: &[u8]) -> Option<Self> {
        let mut scratch = [Slot::EMPTY; SLOTS];
        let read = json::read(payload, &CLAIMS, IJson, &mut scratch, |reader| {
            let mut extra = Self::default();
            let mut members = reader.value().members()?;
            while let Some((name, mut value)) = members.next()? {
                if name == "tenant" {
                    extra.tenant = Some(text(value.str()?)?.into());
                } else if name == "resource" && value.kind()? == json::Kind::Array {
                    let mut items = value.elements()?;
                    let mut count = 0_usize;
                    while let Some(item) = items.next()? {
                        extra.resource = Some(text(item.str()?)?.into());
                        count = count.saturating_add(1);
                    }
                    if count != 1 {
                        extra.resource = None;
                    }
                } else if name == "resource" {
                    extra.resource = Some(text(value.str()?)?.into());
                } else if name == "cnf" {
                    let mut members = value.members()?;
                    while let Some((member, value)) = members.next()? {
                        if member == "jkt" {
                            extra.jkt = digest(&text(value.str()?)?);
                        }
                    }
                    // A `cnf` with no `jkt` of a DPoP key names a binding that the bridge cannot check.
                    if extra.jkt.is_none() {
                        return Ok(None);
                    }
                }
            }
            Ok(Some(extra))
        });
        read.ok().flatten()
    }
}

/// The 32 bytes of the base64url text `text` of 43 characters, or `None`.
fn digest(text: &str) -> Option<[u8; 32]> {
    (text.len() == 43).then_some(())?;
    let mut out = [0; 32];
    Url.decode(text.as_bytes(), &mut out).ok()?;
    Some(out)
}
