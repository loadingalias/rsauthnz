//! OAuth identifies the user. OpenID Connect checks the subject of an already verified ID token.

use alloc::boxed::Box;
use core::fmt;

use rscodec::json::{self, Profile::IJson, Slot};
use rscrypto::SecretVec;

use super::{
    Error, Exchange, FetchError, Fetched, Identity, IdentitySource, Issuer, Presented, RelyingParty, Sent, SignIn,
    Transaction, api,
};
use crate::clear::cleared;
use crate::time::Reading;

const RESPONSE: json::Limits = json::Limits {
    input_bytes_max: 16 * 1024,
    depth_max: 4,
    string_bytes_max: 4096,
    members_max: 128,
    elements_max: 64,
    number_digits_max: 20,
};

/// The most bytes of a decoded user response.
pub const USER_INFO_BYTES_MAX: usize = RESPONSE.input_bytes_max as usize;

/// An authenticated HTTPS GET for the current login. Never follow a redirect or log the header.
pub struct UserInfo<'a> {
    issuer: &'a Issuer,
    url: &'a str,
    authorization: SecretVec,
    tokens: Option<api::Tokens>,
    transaction: Transaction,
}

pub(super) struct SubjectCheck {
    url: Box<str>,
    pub(super) scope: Box<str>,
}

impl RelyingParty {
    pub(crate) fn require_user_info(&mut self, id: &str, url: &str, scopes: &[&str]) -> Result<(), Error> {
        let (at, _) = self.indexed(id)?;
        let issuer = &mut self.issuers[at];
        (issuer.subject_check.is_none()
            && issuer.user_endpoint.is_none()
            && issuer.api.is_none()
            && issuer.fedcm.is_none()
            && !matches!(issuer.client.auth, super::Auth::Public)
            && issuer.client.dpop.is_none()
            && issuer.client.tls().is_none()
            && !url.contains('\\')
            && api::valid(scopes))
        .ok_or(Error::Config)?;
        issuer.subject_check = Some(SubjectCheck {
            url: super::address(url, super::Part::Endpoint)?,
            scope: issuer.request_scope(scopes),
        });
        Ok(())
    }
}

pub(super) fn bearer(reply: api::Reply<'_>) -> Result<SecretVec, Error> {
    (reply.expires != Some(0)).ok_or(Error::Token)?;
    cleared(|| {
        let token = api::secret(reply.access.ok_or(Error::Token)?)?;
        Ok(SecretVec::from_vec([b"Bearer ".as_slice(), token.as_bytes()].concat()))
    })
}

impl fmt::Debug for UserInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserInfo(..)")
    }
}

fn body(fetched: Result<Fetched<'_>, FetchError>) -> Result<&[u8], Error> {
    let reply = fetched?;
    Presented::check(None, reply.presented)?;
    (reply.status == 200).ok_or(Error::Provider)?;
    Ok(reply.body)
}

impl Exchange {
    pub(crate) fn subject_request(self, rp: &RelyingParty, authorization: SecretVec) -> Result<UserInfo<'_>, Error> {
        let issuer = rp.issuer(&self.issuer).ok_or(Error::Record)?;
        let check = issuer.subject_check.as_ref().ok_or(Error::Config)?;
        Ok(UserInfo {
            issuer,
            url: &check.url,
            authorization,
            tokens: None,
            transaction: self.transaction,
        })
    }

    /// Use the OAuth token response to request the authenticated user's ID.
    /// Send `Accept: application/json` on the token request and on this GET.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One bounded token response.
    ///
    /// # Errors
    ///
    /// [`Error::Requested`] before the token request, [`Error::Config`] for an OpenID provider,
    /// [`Error::Expired`] after expiry, or [`Error::Token`] for an invalid bearer response.
    pub fn user_info<'a>(
        self,
        rp: &'a RelyingParty,
        fetched: Result<Fetched<'_>, FetchError>,
        now: Reading,
    ) -> Result<UserInfo<'a>, Error> {
        (self.sent == Sent::Once).ok_or(Error::Requested)?;
        let issuer = rp.issuer(&self.issuer).ok_or(Error::Record)?;
        let url = issuer.user_endpoint.as_deref().ok_or(Error::Config)?;
        (now.latest()? < self.transaction.end).ok_or(Error::Expired)?;
        let reply = cleared(|| api::Reply::read(body(fetched)?, api::Source::UserInfo))?;
        reply.id_token.is_none().ok_or(Error::Token)?;
        Ok(UserInfo {
            issuer,
            url,
            tokens: self.kept(issuer, &reply)?,
            authorization: bearer(reply)?,
            transaction: self.transaction,
        })
    }
}

impl UserInfo<'_> {
    /// The configured HTTPS address.
    #[must_use]
    pub const fn url(&self) -> &str {
        self.url
    }

    /// The complete `Authorization` value. Use it only at [`Self::url`].
    #[must_use]
    pub fn authorization(&self) -> &[u8] {
        self.authorization.as_bytes()
    }

    /// Take the complete response of this GET. Only an API sign-in keeps its tokens.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). At most [`USER_INFO_BYTES_MAX`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Fetch`] for an incomplete response, [`Error::Provider`] for a status other than 200,
    /// [`Error::Claims`] for a missing or invalid account ID, or [`Error::Expired`] at the deadline.
    pub fn finish(self, fetched: Result<Fetched<'_>, FetchError>, now: Reading) -> Result<SignIn, Error> {
        self.issuer.user_endpoint.is_some().ok_or(Error::Config)?;
        let sign_in = self.transaction.verify(self.issuer, UserReply(body(fetched)?), now)?;
        Ok(SignIn {
            tokens: self.tokens,
            ..sign_in
        })
    }

    pub(crate) fn confirm(self, login: SignIn, fetched: Fetched<'_>, now: Reading) -> Result<SignIn, Error> {
        (self.transaction.key == login.key && self.transaction.version == login.version).ok_or(Error::Record)?;
        (now.latest()? < self.transaction.end).ok_or(Error::Expired)?;
        let mut scratch = [Slot::EMPTY; 4 * (128 + 1)];
        let matches = json::read(body(Ok(fetched))?, &RESPONSE, IJson, &mut scratch, |reader| {
            let mut found = false;
            let mut members = reader.value().members()?;
            while let Some((name, value)) = members.next()? {
                if name == "sub" {
                    found = value.str()? == &*login.evidence.subject;
                } else if name == "error" {
                    return Ok(false);
                }
            }
            Ok(found)
        })
        .map_err(|_| Error::Claims)?;
        matches.then_some(login).ok_or(Error::Claims)
    }
}

struct UserReply<'a>(&'a [u8]);

impl IdentitySource for UserReply<'_> {
    fn verify(self, _: &Issuer, _: &Transaction, _: Reading) -> Result<Identity, Error> {
        let mut scratch = [Slot::EMPTY; 4 * (128 + 1)];
        let subject = json::read(self.0, &RESPONSE, IJson, &mut scratch, |reader| {
            let mut id = None;
            let mut members = reader.value().members()?;
            while let Some((name, value)) = members.next()? {
                if name == "id" {
                    id = Some(value.number()?.to_u64()?);
                } else if name == "error" {
                    return Ok(None);
                }
            }
            Ok(id)
        })
        .map_err(|_| Error::Claims)?
        .filter(|id| *id != 0)
        .ok_or(Error::Claims)?;
        Ok(Identity {
            subject: subject.to_string().into(),
            open_id: None,
        })
    }
}
